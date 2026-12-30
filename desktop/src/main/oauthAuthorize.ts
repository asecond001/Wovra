import fs from "node:fs";
import path from "node:path";
import { InvalidArgError } from "./validate";

export type OnboardingInstallKind = "fresh" | "migrated_existing";

interface InstallMarkerFile {
  version: 1;
  installKind: OnboardingInstallKind;
  firstSeenAtMs: number;
}

/**
 * Determines and persists whether this desktop state directory represents a genuine fresh
 * install (empty HOME where `dbPath` did not exist yet before `wovrad` launched) vs an upgrade
 * of an existing pre-Phase-4 workspace (`dbPath` already existed before the marker file).
 *
 * Must be called BEFORE `connectOrLaunchDaemon` spawns `wovrad` (which creates `dbPath` and
 * seeds `proj-default`).
 */
export function resolveOnboardingInstallKind(cfg: {
  dbPath: string;
  stateDir: string | null;
}): OnboardingInstallKind {
  const dir = cfg.stateDir ?? path.dirname(cfg.dbPath);
  const markerPath = path.join(dir, "onboarding-ui.json");
  try {
    if (fs.existsSync(markerPath)) {
      const raw = JSON.parse(fs.readFileSync(markerPath, "utf8")) as Partial<InstallMarkerFile>;
      if (raw.installKind === "fresh" || raw.installKind === "migrated_existing") {
        return raw.installKind;
      }
    }
  } catch {
    // Fall through and re-evaluate cleanly if marker was unreadable/corrupted.
  }

  const installKind: OnboardingInstallKind = fs.existsSync(cfg.dbPath)
    ? "migrated_existing"
    : "fresh";
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${markerPath}.${process.pid}.${Date.now()}.tmp`;
    const body: InstallMarkerFile = {
      version: 1,
      installKind,
      firstSeenAtMs: Date.now(),
    };
    fs.writeFileSync(tmp, JSON.stringify(body), { mode: 0o600 });
    fs.renameSync(tmp, markerPath);
  } catch {
    // Non-fatal: still return the accurate classification for this session.
  }
  return installKind;
}

function normalizedHostname(parsed: URL): string {
  // Node's URL.hostname keeps brackets around IPv6 literals, e.g. "[::1]".
  const host = parsed.hostname.toLowerCase();
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

export function isLoopbackHostname(parsed: URL): boolean {
  const host = normalizedHostname(parsed);
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

/**
 * Strictly validates an OAuth authorize URL returned by `wovrad`:
 * - Rejects malformed URLs and any embedded userinfo (`user:pass@host`).
 * - Allows `https://`, or `http://` ONLY for loopback (`127.0.0.1`, `localhost`, `[::1]`)
 *   when `allowInsecureLoopback` was explicitly enabled for the sign-in service.
 * - Requires exact origin match with `expectedServiceUrl` and exact `/v1/auth/authorize` path
 *   under that service's base path.
 */
export function validateOAuthAuthorizeUrl(params: {
  rawUrl: string;
  expectedServiceUrl: string;
  allowInsecureLoopback: boolean;
}): string {
  const raw = params.rawUrl.trim();
  if (!raw || raw.length > 4096) {
    throw new InvalidArgError("ERR_AUTH_URL_INVALID: authorize_url length out of range");
  }
  let parsed: URL;
  let expected: URL;
  try {
    parsed = new URL(raw);
    expected = new URL(params.expectedServiceUrl.trim());
  } catch {
    throw new InvalidArgError("ERR_AUTH_URL_INVALID: malformed authorize_url or service url");
  }
  if (parsed.username || parsed.password || expected.username || expected.password) {
    throw new InvalidArgError("ERR_AUTH_URL_INVALID: userinfo is forbidden in authorize_url");
  }
  const loopback = isLoopbackHostname(parsed);
  if (parsed.protocol === "https:") {
    // Allowed if origin matches service below.
  } else if (parsed.protocol === "http:") {
    if (!loopback || !params.allowInsecureLoopback) {
      throw new InvalidArgError(
        "ERR_AUTH_URL_INVALID: http:// authorize_url requires explicit loopback debug permission"
      );
    }
  } else {
    throw new InvalidArgError("ERR_AUTH_URL_INVALID: authorize_url scheme must be https or allowed loopback http");
  }

  if (parsed.origin !== expected.origin) {
    throw new InvalidArgError("ERR_AUTH_URL_INVALID: authorize_url origin does not match account service");
  }
  const basePath = expected.pathname.replace(/\/+$/, "");
  const requiredPath = `${basePath}/v1/auth/authorize`;
  if (parsed.pathname !== requiredPath) {
    throw new InvalidArgError(
      `ERR_AUTH_URL_INVALID: authorize_url path must be ${requiredPath}`
    );
  }
  return parsed.toString();
}

export interface PendingOAuthAuthorize {
  attemptId: string;
  authorizeUrl: string;
  expiresAtMs: number;
}

/**
 * Main-process store binding active OAuth browser-open permissions to the originating window
 * (`senderId`), daemon-issued `attempt_id`, expiry timestamp, one-time consumption, and
 * monotonic start/invalidation sequence numbers so late `sign_in_start` completions after
 * `reset`/`skip_local`/re-start/window-destroy can never resurrect stale grants.
 */
export class OAuthAuthorizeStore {
  private readonly pending = new Map<number, PendingOAuthAuthorize>();
  private seq = 0;

  /** Reserves a sequence token before starting an OAuth sign-in, clearing any prior grant. */
  beginStart(): number {
    this.seq += 1;
    this.pending.clear();
    return this.seq;
  }

  /** Records a verified authorize URL only if `token` is still the latest start/invalidation sequence. */
  record(senderId: number, entry: PendingOAuthAuthorize, token?: number): boolean {
    if (token !== undefined && token !== this.seq) {
      return false;
    }
    if (token === undefined) {
      this.seq += 1;
    }
    this.pending.clear();
    this.pending.set(senderId, { ...entry });
    return true;
  }

  invalidateWindow(senderId: number): void {
    this.seq += 1;
    this.pending.delete(senderId);
  }

  invalidateAll(): void {
    this.seq += 1;
    this.pending.clear();
  }

  consume(senderId: number, attemptId: string, nowMs = Date.now()): string {
    const entry = this.pending.get(senderId);
    if (!entry || entry.attemptId !== attemptId) {
      throw new InvalidArgError(
        "ERR_AUTH_ATTEMPT_INVALID: no active OAuth sign-in attempt matches this window"
      );
    }
    this.pending.delete(senderId);
    if (nowMs >= entry.expiresAtMs) {
      throw new InvalidArgError("ERR_AUTH_ATTEMPT_EXPIRED: OAuth sign-in attempt has expired");
    }
    return entry.authorizeUrl;
  }
}

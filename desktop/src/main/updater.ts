import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { app, type Session } from "electron";
import { autoUpdater, type UpdateInfo } from "electron-updater";
import type {
  ActiveTaskRef,
  DaemonUpdatePreflight,
  InstallUpdateOptions,
  InstallUpdateResult,
  M1Overview,
  M3FleetStatus,
  UpdaterState,
} from "../shared/types";
import * as contract from "./contract";
import {
  disconnect,
  isCurrentDaemonOwnedByUs,
  setDaemonReconnectPaused,
  shutdownLaunchedDaemonViaIpc,
  withDaemon,
} from "./session";
import { flushAllOpenWindows, onQuitCancelled } from "./windows";

const DEFAULT_UPDATE_REPO = "asecond001/Wovra";
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const M1_ACTIVE_STATES = new Set(["running", "verifying", "merging"]);
const M3_ACTIVE_STATES = new Set([
  "leased",
  "claimed",
  "running",
  "verifying",
  "reconciling",
  "cancel_requested",
]);
const MAX_YAML_BYTES = 256 * 1024;
const MAX_TEST_ARTIFACT_BYTES = 32 * 1024 * 1024;
const MAX_REDIRECTS = 5;

export type UpdateFeedConfig =
  | { provider: "github"; owner: string; repo: string }
  | { provider: "generic"; url: string };

/**
 * Validates any update URL (initial feed URL, manifest download URL, or HTTP redirect target):
 * - Forbids embedded credentials (`user:pass@`).
 * - Production (`isPackaged=true`): strictly requires `https:`.
 * - Non-packaged dev/E2E (`isPackaged=false`): allows `https:` or loopback `http://127.0.0.1` / `localhost`.
 */
export function assertSafeUpdateUrl(rawUrl: string, isPackaged: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("ERR_UPDATE_INSECURE_FEED: invalid update URL");
  }
  if (parsed.username || parsed.password) {
    throw new Error("ERR_UPDATE_INSECURE_FEED: credentials are not allowed in update URL");
  }
  const isLoopback =
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "::1" ||
    parsed.hostname === "[::1]";
  if (isPackaged) {
    if (parsed.protocol !== "https:") {
      throw new Error("ERR_UPDATE_INSECURE_FEED: packaged builds require https:// update URLs");
    }
  } else if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(
      "ERR_UPDATE_INSECURE_FEED: only https:// or loopback http://127.0.0.1 is allowed"
    );
  }
  return parsed;
}

/**
 * Resolves the update feed configuration with strict transport security.
 */
export function resolveUpdateFeedConfig(opts: {
  isPackaged: boolean;
  env?: NodeJS.ProcessEnv;
}): UpdateFeedConfig {
  const env = opts.env ?? process.env;
  const rawUrl = env.WOVRA_UPDATE_FEED_URL?.trim();
  if (rawUrl) {
    const parsed = assertSafeUpdateUrl(rawUrl, opts.isPackaged);
    return { provider: "generic", url: parsed.toString().replace(/\/+$/, "") };
  }

  const repoSpec = (env.WOVRA_UPDATE_REPO || DEFAULT_UPDATE_REPO).trim();
  if (!REPO_RE.test(repoSpec)) {
    throw new Error("ERR_UPDATE_CONFIG: WOVRA_UPDATE_REPO must be owner/repo");
  }
  const [owner, repo] = repoSpec.split("/");
  return { provider: "github", owner, repo };
}

/** Redacts bearer tokens, URL credentials, query secrets, and absolute filesystem paths. */
export function sanitizeUpdateError(err: unknown): string {
  let msg = String((err as Error)?.message ?? err ?? "unknown updater error");
  msg = msg.replace(/\b(Bearer|Basic|token)\s+[A-Za-z0-9._~+/-]+=*/gi, "$1 [REDACTED]");
  msg = msg.replace(/\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]+\b/g, "[REDACTED]");
  msg = msg.replace(/([?&](?:token|access_token|sig|signature|key|auth)=)[^&\s]+/gi, "$1[REDACTED]");
  msg = msg.replace(/(https?:\/\/)[^@\s/]+@/gi, "$1[REDACTED]@");
  msg = msg.replace(/(?:\/(?:Users|private|tmp|var|home|opt|Applications)\/[^\s:,;'"]+)/g, "[PATH]");
  msg = msg.replace(/[A-Za-z]:\\(?:[^\s:,;'"]+\\)*[^\s:,;'"]+/g, "[PATH]");
  return msg.replace(/\s+/g, " ").trim().slice(0, 300) || "更新失败";
}

/** Sanitized logger replacement for `autoUpdater.logger` so raw URLs/tokens/paths never leak. */
export function createSanitizedUpdaterLogger(
  sink?: (level: "info" | "warn" | "error" | "debug", message: string) => void
) {
  const emit = (level: "info" | "warn" | "error" | "debug", msg?: unknown) => {
    const clean = sanitizeUpdateError(msg ?? "");
    sink?.(level, clean);
  };
  return {
    info: (msg?: unknown) => emit("info", msg),
    warn: (msg?: unknown) => emit("warn", msg),
    error: (msg?: unknown) => emit("error", msg),
    debug: (msg?: unknown) => emit("debug", msg),
  };
}

/**
 * Installs a full-chain HTTPS webRequest guard on `autoUpdater.netSession` (covering initial
 * manifest requests, artifact downloads, and every HTTP redirect target).
 */
export function installUpdaterHttpsGuard(netSession: Session, isPackaged: boolean): void {
  netSession.webRequest.onBeforeRequest((details, callback) => {
    try {
      assertSafeUpdateUrl(details.url, isPackaged);
      callback({ cancel: false });
    } catch {
      callback({ cancel: true });
    }
  });
}

/** Compares two semver strings (returns >0 if a > b, <0 if a < b, 0 if equal). */
export function compareSemver(a: string, b: string): number {
  const parse = (v: string) =>
    v
      .trim()
      .replace(/^v/i, "")
      .split("-")[0]
      .split(".")
      .map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export interface ParsedFeedManifest {
  version: string;
  path: string;
  sha512: string;
  releaseDate: string | null;
  releaseNotes: string | null;
}

/** Minimal strict parser for `latest-mac.yml` / `latest.yml` served by static update feeds. */
export function parseLatestYaml(raw: string): ParsedFeedManifest {
  const fields: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const m = /^([A-Za-z0-9_]+):\s*(.+?)\s*$/.exec(line);
    if (!m) continue;
    const key = m[1];
    let val = m[2].trim();
    if (
      (val.startsWith("'") && val.endsWith("'")) ||
      (val.startsWith('"') && val.endsWith('"'))
    ) {
      val = val.slice(1, -1);
    }
    if (!(key in fields)) fields[key] = val;
  }
  const version = fields.version ?? "";
  const artifactPath = fields.path || fields.url || "";
  const sha512 = fields.sha512 ?? "";
  if (!version || !artifactPath || !sha512) {
    throw new Error("ERR_UPDATE_MANIFEST: latest manifest missing version, path, or sha512");
  }
  if (artifactPath.includes("..") || artifactPath.startsWith("/") || artifactPath.includes("\\")) {
    throw new Error("ERR_UPDATE_MANIFEST: unsafe artifact path in update manifest");
  }
  return {
    version,
    path: artifactPath,
    sha512,
    releaseDate: fields.releaseDate ?? null,
    releaseNotes: fields.releaseNotes ?? null,
  };
}

/**
 * Extracts all active / transitional M1 graphs (`running`, `verifying`, `merging`, or
 * `verifying === true` during `ready_to_integrate`) and M3 tasks (`leased`, `claimed`,
 * `running`, `verifying`, `reconciling`, `cancel_requested`).
 */
export function findActiveTasksFromSnapshots(
  overview: M1Overview | null,
  fleet: M3FleetStatus | null
): ActiveTaskRef[] {
  const out: ActiveTaskRef[] = [];
  const seen = new Set<string>();
  const add = (ref: ActiveTaskRef) => {
    const key = `${ref.kind}:${ref.id}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(ref);
  };

  if (overview) {
    for (const g of [...overview.pending_graphs, ...overview.graphs]) {
      const st = g.status.trim().toLowerCase();
      if (M1_ACTIVE_STATES.has(st) || g.verifying === true) {
        add({
          kind: "m1_graph",
          id: g.id,
          title: g.title || g.id,
          state: g.verifying ? "verifying" : st,
        });
      }
    }
  }
  if (fleet) {
    for (const t of fleet.tasks) {
      const st = t.state.trim().toLowerCase();
      if (M3_ACTIVE_STATES.has(st)) {
        add({
          kind: "m3_task",
          id: t.task_id,
          title: `${t.task_id} (${t.engine})`,
          state: st,
        });
      }
    }
  }
  return out;
}

function formatReleaseNotes(notes: UpdateInfo["releaseNotes"]): string | null {
  if (!notes) return null;
  if (typeof notes === "string") return notes.slice(0, 4000);
  if (Array.isArray(notes)) {
    return notes
      .map((n) => (typeof n?.note === "string" ? `${n.version ?? ""}: ${n.note}` : ""))
      .filter(Boolean)
      .join("\n")
      .slice(0, 4000);
  }
  return null;
}

const MAC_UNSIGNED_REASON =
  "本地未签名构建，请使用经 Apple 签名的正式发布包启用自动更新";

/**
 * Parses combined `stdout + stderr` from `codesign -dv --verbose=4 <App.app>`.
 * `codesign` writes `Signature=adhoc` and `TeamIdentifier=not set` to `stderr`, so checking
 * only `stdout` would misclassify ad-hoc bundles as signed. Requires a real
 * `Developer ID Application:` authority and a non-empty `TeamIdentifier`.
 */
export function parseMacCodesignOutput(
  combinedOutput: string,
  exitStatus: number | null
): { signed: boolean; reason: string | null } {
  if (exitStatus !== 0) {
    return { signed: false, reason: MAC_UNSIGNED_REASON };
  }
  if (
    /Signature=adhoc/i.test(combinedOutput) ||
    /code object is not signed/i.test(combinedOutput)
  ) {
    return { signed: false, reason: MAC_UNSIGNED_REASON };
  }
  const hasDevId = /^Authority=Developer ID Application:/m.test(combinedOutput);
  const teamMatch = /^TeamIdentifier=(.+)$/m.exec(combinedOutput);
  const teamId = teamMatch?.[1]?.trim() ?? "";
  const validTeam = teamId.length > 0 && teamId.toLowerCase() !== "not set";
  if (!hasDevId || !validTeam) {
    return { signed: false, reason: MAC_UNSIGNED_REASON };
  }
  return { signed: true, reason: null };
}

/** Runs `codesign -dv --verbose=4` on a macOS `.app` bundle, inspecting merged stdout + stderr. */
export function inspectMacBundleSignature(bundlePath: string): {
  signed: boolean;
  reason: string | null;
} {
  if (process.platform !== "darwin") return { signed: true, reason: null };
  const res = spawnSync("codesign", ["-dv", "--verbose=4", bundlePath], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 3_000,
  });
  const combined = `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
  return parseMacCodesignOutput(combined, res.status);
}

/**
 * Fetches an update manifest or artifact while strictly checking EVERY URL — including all
 * HTTP 3xx redirect targets — through `assertSafeUpdateUrl`.
 */
export function fetchUpdateBuffer(
  urlStr: string,
  maxBytes: number,
  isPackaged: boolean,
  onProgress?: (transferred: number, total: number) => void,
  redirectDepth = 0
): Promise<Buffer> {
  let u: URL;
  try {
    u = assertSafeUpdateUrl(urlStr, isPackaged);
  } catch (err) {
    return Promise.reject(err);
  }
  return new Promise((resolve, reject) => {
    const mod = u.protocol === "https:" ? https : http;
    const req = mod.get(u, { timeout: 10_000 }, (res) => {
      const code = res.statusCode ?? 0;
      if (code >= 300 && code < 400 && res.headers.location) {
        res.resume();
        if (redirectDepth >= MAX_REDIRECTS) {
          reject(new Error("ERR_UPDATE_REDIRECT: too many redirects"));
          return;
        }
        let nextUrl: string;
        try {
          nextUrl = new URL(res.headers.location, u).toString();
          assertSafeUpdateUrl(nextUrl, isPackaged);
        } catch (err) {
          reject(err);
          return;
        }
        fetchUpdateBuffer(nextUrl, maxBytes, isPackaged, onProgress, redirectDepth + 1).then(
          resolve,
          reject
        );
        return;
      }
      if (code < 200 || code >= 300) {
        res.resume();
        reject(new Error(`HTTP ${code}`));
        return;
      }
      const total = Number(res.headers["content-length"] ?? 0) || 0;
      let received = 0;
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => {
        received += chunk.length;
        if (received > maxBytes) {
          req.destroy();
          reject(new Error("ERR_UPDATE_TOO_LARGE: update response exceeds limit"));
          return;
        }
        chunks.push(chunk);
        onProgress?.(received, total || received);
      });
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    });
    req.on("timeout", () => {
      req.destroy(new Error("ERR_UPDATE_TIMEOUT: request timed out"));
    });
    req.on("error", reject);
  });
}

/** E2E hooks (only active when `!app.isPackaged && WOVRA_E2E_VERIFY=1`). */
export const updaterTestHooks: {
  feedUrl?: string;
  currentVersion?: string;
  ownsDaemon?: boolean;
  preflight?: (params: { pause_new_tasks?: boolean }) => Promise<DaemonUpdatePreflight>;
  onFlushDrafts?: () => Promise<{ ok: boolean; flushedCount: number; failedCount: number }>;
  onPauseReconnect?: (paused: boolean) => void;
  onShutdownDaemon?: (
    daemonInstanceId: string,
    forceWithActiveTasks: boolean
  ) => Promise<{ stopped: boolean; pid: number | null; wasLaunchedByUs: boolean; error?: string }>;
  onQuitAndInstall?: (isSilent: boolean, isForceRunAfter: boolean) => void;
  onConfigureGuard?: () => void;
} = {};

/** The version of this package, next to the compiled code both in a checkout and in the app. */
function packageVersion(): string {
  const file = path.resolve(__dirname, "../../../package.json");
  return String((JSON.parse(fs.readFileSync(file, "utf8")) as { version: unknown }).version);
}

class UpdaterService {
  private configured = false;
  private cachedSignature: { signed: boolean; reason: string | null } | null = null;
  private pendingFeedManifest: { baseUrl: string; manifest: ParsedFeedManifest } | null = null;
  private installRollback: ((reason: string) => Promise<void>) | null = null;
  private state: UpdaterState = {
    currentVersion: packageVersion(),
    electronVersion: process.versions.electron ?? "",
    phase: "idle",
    supported: false,
    unsupportedReason: null,
    availableVersion: null,
    releaseDate: null,
    releaseNotes: null,
    progress: null,
    error: null,
    blockedByActiveTasks: false,
    activeTasks: [],
    checkedAtMs: null,
  };

  private isE2e(): boolean {
    return process.env.WOVRA_E2E_VERIFY === "1" && !app?.isPackaged;
  }

  private currentVersion(): string {
    if (this.isE2e() && updaterTestHooks.currentVersion) return updaterTestHooks.currentVersion;
    try {
      // `app.getVersion()` is Electron's own version when started without our package.
      return packageVersion();
    } catch {
      return "0.2.0";
    }
  }

  private testFeedUrl(): string | null {
    if (this.isE2e() && updaterTestHooks.feedUrl) return updaterTestHooks.feedUrl;
    if (!app?.isPackaged && process.env.WOVRA_UPDATE_FEED_URL?.trim()) {
      return process.env.WOVRA_UPDATE_FEED_URL.trim();
    }
    return null;
  }

  private refreshSupport(): void {
    this.state.currentVersion = this.currentVersion();
    if (this.testFeedUrl()) {
      this.state.supported = true;
      this.state.unsupportedReason = null;
      return;
    }
    if (!app?.isPackaged) {
      this.state.supported = false;
      this.state.unsupportedReason =
        "开发模式未打包，应用内自动更新仅在签名发布版启用";
      return;
    }
    if (this.cachedSignature === null) {
      const appBundle = path.resolve(process.execPath, "../../..");
      this.cachedSignature = inspectMacBundleSignature(appBundle);
    }
    if (!this.cachedSignature.signed) {
      this.state.supported = false;
      this.state.unsupportedReason = this.cachedSignature.reason ?? MAC_UNSIGNED_REASON;
      return;
    }
    this.state.supported = true;
    this.state.unsupportedReason = null;
  }

  /**
   * Configures `electron-updater` with strict HTTPS enforcement & sanitized logging.
   * `this.configured` is set ONLY after all validation and wiring succeed (P1-6).
   */
  configureElectronUpdater(opts?: { isPackaged?: boolean; env?: NodeJS.ProcessEnv }): void {
    if (this.configured) return;
    const isPackaged = opts?.isPackaged ?? Boolean(app?.isPackaged);
    const feed = resolveUpdateFeedConfig({ isPackaged, env: opts?.env });

    autoUpdater.logger = createSanitizedUpdaterLogger();
    autoUpdater.autoDownload = false;
    autoUpdater.autoInstallOnAppQuit = false;
    if (feed.provider === "generic") {
      autoUpdater.setFeedURL({ provider: "generic", url: feed.url });
    } else {
      autoUpdater.setFeedURL({ provider: "github", owner: feed.owner, repo: feed.repo });
    }
    installUpdaterHttpsGuard(autoUpdater.netSession, isPackaged);
    updaterTestHooks.onConfigureGuard?.();

    autoUpdater.on("checking-for-update", () => {
      this.state = {
        ...this.state,
        phase: "checking",
        error: null,
        blockedByActiveTasks: false,
      };
    });
    autoUpdater.on("update-available", (info) => {
      this.state = {
        ...this.state,
        phase: "available",
        availableVersion: info.version,
        releaseDate: info.releaseDate ?? null,
        releaseNotes: formatReleaseNotes(info.releaseNotes),
        progress: null,
        error: null,
        checkedAtMs: Date.now(),
      };
    });
    autoUpdater.on("update-not-available", () => {
      this.state = {
        ...this.state,
        phase: "not-available",
        availableVersion: null,
        releaseDate: null,
        releaseNotes: null,
        progress: null,
        error: null,
        checkedAtMs: Date.now(),
      };
    });
    autoUpdater.on("download-progress", (p) => {
      this.state = {
        ...this.state,
        phase: "downloading",
        progress: {
          percent: Math.round(p.percent * 10) / 10,
          transferred: p.transferred,
          total: p.total,
        },
        error: null,
      };
    });
    autoUpdater.on("update-downloaded", (info) => {
      this.state = {
        ...this.state,
        phase: "downloaded",
        availableVersion: info.version,
        releaseDate: info.releaseDate ?? this.state.releaseDate,
        releaseNotes: formatReleaseNotes(info.releaseNotes) ?? this.state.releaseNotes,
        progress: this.state.progress
          ? { ...this.state.progress, percent: 100 }
          : { percent: 100, transferred: 0, total: 0 },
        error: null,
      };
    });
    autoUpdater.on("error", (err) => {
      if (this.installRollback) {
        void this.installRollback(String((err as Error)?.message ?? err));
        return;
      }
      this.state = {
        ...this.state,
        phase: "error",
        error: sanitizeUpdateError(err),
      };
    });

    // Mark configured ONLY after every validation and listener registration succeeded.
    this.configured = true;
  }

  /**
   * Triggers the active install rollback path as if `autoUpdater` emitted an asynchronous
   * `error` event after `quitAndInstall` was called without exiting the app (E2E only).
   */
  async handleAsyncInstallErrorForTest(err: unknown): Promise<void> {
    if (!this.isE2e()) return;
    if (this.installRollback) {
      await this.installRollback(String((err as Error)?.message ?? err));
    }
  }

  isConfigured(): boolean {
    return this.configured;
  }

  getState(): UpdaterState {
    this.refreshSupport();
    return {
      ...this.state,
      progress: this.state.progress ? { ...this.state.progress } : null,
      activeTasks: this.state.activeTasks.map((t) => ({ ...t })),
    };
  }

  /** Resets in-memory updater state (E2E only). */
  resetForTest(): void {
    if (!this.isE2e()) return;
    this.configured = false;
    this.pendingFeedManifest = null;
    this.installRollback = null;
    onQuitCancelled(null);
    this.state = {
      currentVersion: this.currentVersion(),
      electronVersion: process.versions.electron ?? "",
      phase: "idle",
      supported: false,
      unsupportedReason: null,
      availableVersion: null,
      releaseDate: null,
      releaseNotes: null,
      progress: null,
      error: null,
      blockedByActiveTasks: false,
      activeTasks: [],
      checkedAtMs: null,
    };
    this.refreshSupport();
  }

  async checkForUpdates(): Promise<UpdaterState> {
    this.refreshSupport();
    if (!this.state.supported) {
      return this.getState();
    }
    const testFeed = this.testFeedUrl();
    if (testFeed) {
      this.state = {
        ...this.state,
        phase: "checking",
        error: null,
        blockedByActiveTasks: false,
        activeTasks: [],
      };
      try {
        const isPackaged = Boolean(app?.isPackaged);
        const cfg = resolveUpdateFeedConfig({
          isPackaged,
          env: { ...process.env, WOVRA_UPDATE_FEED_URL: testFeed },
        });
        const baseUrl = cfg.provider === "generic" ? cfg.url : "";
        const manifestName = process.platform === "darwin" ? "latest-mac.yml" : "latest.yml";
        const buf = await fetchUpdateBuffer(
          `${baseUrl}/${manifestName}`,
          MAX_YAML_BYTES,
          isPackaged
        );
        const manifest = parseLatestYaml(buf.toString("utf8"));
        const cmp = compareSemver(manifest.version, this.currentVersion());
        if (cmp > 0) {
          this.pendingFeedManifest = { baseUrl, manifest };
          this.state = {
            ...this.state,
            phase: "available",
            availableVersion: manifest.version,
            releaseDate: manifest.releaseDate,
            releaseNotes: manifest.releaseNotes,
            progress: null,
            error: null,
            checkedAtMs: Date.now(),
          };
        } else {
          this.pendingFeedManifest = null;
          this.state = {
            ...this.state,
            phase: "not-available",
            availableVersion: null,
            releaseDate: null,
            releaseNotes: null,
            progress: null,
            error: null,
            checkedAtMs: Date.now(),
          };
        }
      } catch (err) {
        this.pendingFeedManifest = null;
        this.state = {
          ...this.state,
          phase: "error",
          error: sanitizeUpdateError(err),
          checkedAtMs: Date.now(),
        };
      }
      return this.getState();
    }

    try {
      this.configureElectronUpdater();
      await autoUpdater.checkForUpdates();
    } catch (err) {
      this.state = {
        ...this.state,
        phase: "error",
        error: sanitizeUpdateError(err),
        checkedAtMs: Date.now(),
      };
    }
    return this.getState();
  }

  async downloadUpdate(): Promise<UpdaterState> {
    this.refreshSupport();
    if (!this.state.supported) {
      return this.getState();
    }
    if (this.state.phase !== "available") {
      throw new Error("ERR_UPDATE_NOT_AVAILABLE: no downloadable update is currently available");
    }

    const testFeed = this.testFeedUrl();
    if (testFeed && this.pendingFeedManifest) {
      const { baseUrl, manifest } = this.pendingFeedManifest;
      const isPackaged = Boolean(app?.isPackaged);
      this.state = {
        ...this.state,
        phase: "downloading",
        progress: { percent: 0, transferred: 0, total: 0 },
        error: null,
      };
      try {
        const artifact = await fetchUpdateBuffer(
          `${baseUrl}/${encodeURI(manifest.path)}`,
          MAX_TEST_ARTIFACT_BYTES,
          isPackaged,
          (transferred, total) => {
            const percent =
              total > 0 ? Math.min(100, Math.round((transferred / total) * 1000) / 10) : 0;
            this.state = {
              ...this.state,
              phase: "downloading",
              progress: { percent, transferred, total },
            };
          }
        );
        const gotSha512 = createHash("sha512").update(artifact).digest("base64");
        if (gotSha512 !== manifest.sha512) {
          throw new Error("ERR_UPDATE_INTEGRITY: downloaded update sha512 mismatch");
        }
        this.state = {
          ...this.state,
          phase: "downloaded",
          progress: { percent: 100, transferred: artifact.length, total: artifact.length },
          error: null,
        };
      } catch (err) {
        this.state = {
          ...this.state,
          phase: "error",
          error: sanitizeUpdateError(err),
        };
      }
      return this.getState();
    }

    try {
      this.configureElectronUpdater();
      await autoUpdater.downloadUpdate();
    } catch (err) {
      this.state = {
        ...this.state,
        phase: "error",
        error: sanitizeUpdateError(err),
      };
    }
    return this.getState();
  }

  /**
   * Authoritative server preflight via `daemon.update.preflight`.
   * - Omit `pauseNewTasks` (`{}`) for read-only preflight so external/reused daemons are never mutated.
   * - Pass `true` only when pausing a daemon owned by this session right before shutdown.
   * - Pass `false` only when rolling back a pause acquired by this session.
   * P0-3 fail-closed guarantee: ANY RPC or query error throws and blocks installation
   * (NEVER treated as an empty active-task list!).
   */
  async runDaemonPreflight(pauseNewTasks?: boolean): Promise<DaemonUpdatePreflight> {
    const params: { pause_new_tasks?: boolean } =
      pauseNewTasks === undefined ? {} : { pause_new_tasks: pauseNewTasks };
    if (this.isE2e() && updaterTestHooks.preflight) {
      return updaterTestHooks.preflight(params);
    }
    return withDaemon(async (s) => {
      const raw = await s.m1.m1Call("daemon.update.preflight", params);
      return contract.daemonUpdatePreflight(raw);
    });
  }

  /**
   * Strict 5-step install sequence (P0-3, P1-1, P1-2, P1-4):
   *   0. Read-only `daemon.update.preflight({})` (omitting `pause_new_tasks`; fail-closed on ANY error).
   *      External or reused daemons NEVER receive `pause_new_tasks` (P1-1).
   *   1. Flush all open windows' unsaved drafts (abort on any failure).
   *   2. If (and ONLY if) this session owns the daemon (verified by `pid` + `daemon_instance_id`),
   *      pause new tasks via `daemon.update.preflight({ pause_new_tasks: true })` and re-check blockers.
   *   3. Pause daemon auto-reconnect / auto-spawn so polls cannot respawn old `wovrad`.
   *   4. If self-launched, call `daemon.shutdown` with `daemon_instance_id` & confirm real exit;
   *      if external/reused, disconnect sockets without shutting down the external daemon.
   *   5. Invoke `autoUpdater.quitAndInstall(false, true)`.
   *   Any failure (preflight, flush, shutdown, sync `quitAndInstall` throw, async `autoUpdater`
   *   `error`, or cancelled quit) runs the unified rollback: restores reconnect & unpauses daemon (P1-2).
   */
  async installUpdate(options: InstallUpdateOptions = {}): Promise<InstallUpdateResult> {
    this.refreshSupport();
    if (!this.state.supported) {
      return {
        ok: false,
        blockedByActiveTasks: false,
        activeTasks: [],
        daemonStopped: false,
        message: this.state.unsupportedReason ?? "当前环境不支持应用内安装更新",
      };
    }
    if (this.state.phase !== "downloaded") {
      throw new Error("ERR_UPDATE_NOT_READY: update has not finished downloading");
    }

    const force = options.forceWithActiveTasks === true;
    const setPaused = (paused: boolean) => {
      if (this.isE2e() && updaterTestHooks.onPauseReconnect) {
        updaterTestHooks.onPauseReconnect(paused);
      } else {
        setDaemonReconnectPaused(paused);
      }
    };

    // Step 0: Read-only authoritative preflight (`{}`, omitting `pause_new_tasks`; fail-closed!).
    let preflight: DaemonUpdatePreflight;
    try {
      preflight = await this.runDaemonPreflight();
    } catch (err) {
      const clean = sanitizeUpdateError(err);
      this.state = {
        ...this.state,
        phase: "error",
        error: `ERR_UPDATE_PREFLIGHT_FAILED: ${clean}`,
        blockedByActiveTasks: false,
        activeTasks: [],
      };
      return {
        ok: false,
        blockedByActiveTasks: false,
        activeTasks: [],
        daemonStopped: false,
        message: `无法确认后台活跃任务状态，已安全阻止更新安装：${clean}`,
      };
    }

    const hasBlock = !preflight.can_install || preflight.active_tasks.length > 0;
    if (hasBlock && !force) {
      this.state = {
        ...this.state,
        blockedByActiveTasks: true,
        activeTasks: preflight.active_tasks,
      };
      return {
        ok: false,
        blockedByActiveTasks: true,
        activeTasks: preflight.active_tasks,
        daemonStopped: false,
        message: `检测到 ${preflight.active_tasks.length} 个正在运行/验证的任务，已阻止自动重启安装；请等待完成或二次确认强制安装`,
      };
    }

    // P1-1: Verify ownership by comparing both live `pid` and startup `daemon_instance_id`.
    const ownsDaemon =
      this.isE2e() && updaterTestHooks.ownsDaemon !== undefined
        ? updaterTestHooks.ownsDaemon
        : isCurrentDaemonOwnedByUs(preflight);

    let daemonDraining = false;
    let reconnectWasPaused = false;
    let rolledBack = false;

    // P1-2: Unified idempotent rollback for every failure/cancel path during install handoff.
    const rollback = async (reason: string, errorPrefix?: string): Promise<void> => {
      if (rolledBack) return;
      rolledBack = true;
      this.installRollback = null;
      onQuitCancelled(null);
      if (reconnectWasPaused) {
        reconnectWasPaused = false;
        setPaused(false);
      }
      if (daemonDraining) {
        daemonDraining = false;
        await this.runDaemonPreflight(false).catch(() => undefined);
      }
      const clean = sanitizeUpdateError(reason);
      this.state = {
        ...this.state,
        phase: "error",
        error: errorPrefix ? `${errorPrefix}: ${clean}` : clean,
        blockedByActiveTasks: false,
        activeTasks: [],
      };
    };

    // Step 1: Flush all open windows' drafts BEFORE pausing/stopping daemon.
    const flushRes =
      this.isE2e() && updaterTestHooks.onFlushDrafts
        ? await updaterTestHooks.onFlushDrafts()
        : await flushAllOpenWindows();
    if (!flushRes.ok) {
      await rollback("未能确认全部窗口草稿已落盘，已中止更新安装", "ERR_UPDATE_DRAFT_FLUSH_FAILED");
      return {
        ok: false,
        blockedByActiveTasks: false,
        activeTasks: [],
        daemonStopped: false,
        message: "存在未能落盘的未保存草稿，已中止更新安装以防数据丢失",
      };
    }

    // Step 2: ONLY if this session owns the daemon, pause new tasks right before shutdown (P1-1).
    let targetInstanceId = preflight.daemon_instance_id;
    let targetPid = preflight.daemon_pid;
    if (ownsDaemon) {
      try {
        const drainCheck = await this.runDaemonPreflight(true);
        daemonDraining = drainCheck.paused_new_tasks;
        targetInstanceId = drainCheck.daemon_instance_id;
        targetPid = drainCheck.daemon_pid;
        if ((!drainCheck.can_install || drainCheck.active_tasks.length > 0) && !force) {
          if (daemonDraining) {
            daemonDraining = false;
            await this.runDaemonPreflight(false).catch(() => undefined);
          }
          this.state = {
            ...this.state,
            blockedByActiveTasks: true,
            activeTasks: drainCheck.active_tasks,
          };
          return {
            ok: false,
            blockedByActiveTasks: true,
            activeTasks: drainCheck.active_tasks,
            daemonStopped: false,
            message: `草稿保存期间检测到新的活跃任务（${drainCheck.active_tasks.length} 个），已取消暂停并阻止重启安装`,
          };
        }
      } catch (err) {
        await rollback(String((err as Error)?.message ?? err), "ERR_UPDATE_PREFLIGHT_FAILED");
        return {
          ok: false,
          blockedByActiveTasks: false,
          activeTasks: [],
          daemonStopped: false,
          message: `暂停新任务失败，已安全中止更新安装：${sanitizeUpdateError(err)}`,
        };
      }
    }

    // Step 3: Pause automatic reconnection / spawning of old `wovrad`.
    reconnectWasPaused = true;
    setPaused(true);

    // Step 4: If self-launched, request cross-platform `daemon.shutdown` & confirm real exit;
    // if external/reused, only disconnect our sockets (never shut down or drain external daemon).
    let daemonStopped = false;
    if (ownsDaemon) {
      const stopRes =
        this.isE2e() && updaterTestHooks.onShutdownDaemon
          ? await updaterTestHooks.onShutdownDaemon(targetInstanceId, force)
          : await shutdownLaunchedDaemonViaIpc(targetInstanceId, targetPid, force);

      if (stopRes.wasLaunchedByUs && !stopRes.stopped) {
        await rollback(stopRes.error ?? "wovrad did not exit cleanly", "ERR_UPDATE_SHUTDOWN_FAILED");
        return {
          ok: false,
          blockedByActiveTasks: false,
          activeTasks: [],
          daemonStopped: false,
          message: `旧版 wovrad 未能确认优雅退出，已中止更新安装并恢复连接：${sanitizeUpdateError(stopRes.error ?? "timeout")}`,
        };
      }
      daemonStopped = stopRes.stopped;
      if (daemonStopped) {
        // The owned daemon has already exited cleanly, so rollback only needs to restore reconnect.
        daemonDraining = false;
      }
    } else if (!this.isE2e()) {
      disconnect();
    }

    this.state = {
      ...this.state,
      blockedByActiveTasks: false,
      activeTasks: [],
    };

    // Arm rollback for async `autoUpdater` errors or cancelled quits after `quitAndInstall`!
    this.installRollback = (reason) => rollback(reason, "ERR_UPDATE_INSTALL_FAILED");
    onQuitCancelled(() => {
      void this.installRollback?.("更新重启已取消，已恢复与 wovrad 的连接");
    });

    // Step 5: Invoke `quitAndInstall(false, true)`; sync errors immediately trigger unified rollback.
    try {
      if (this.isE2e() && updaterTestHooks.onQuitAndInstall) {
        updaterTestHooks.onQuitAndInstall(false, true);
      } else if (!this.testFeedUrl()) {
        disconnect();
        autoUpdater.quitAndInstall(false, true);
      }
    } catch (err) {
      await rollback(String((err as Error)?.message ?? err), "ERR_UPDATE_INSTALL_FAILED");
      return {
        ok: false,
        blockedByActiveTasks: false,
        activeTasks: [],
        daemonStopped: false,
        message: `启动更新安装失败，已恢复守护进程连接：${sanitizeUpdateError(err)}`,
      };
    }

    return {
      ok: true,
      blockedByActiveTasks: false,
      activeTasks: [],
      daemonStopped,
      message: daemonStopped
        ? "草稿已落盘且本机 wovrad 已优雅退出，正在重启并安装更新…"
        : "草稿已落盘，正在重启并安装更新（外部或复用的 wovrad 保持正常运行，请在重启后同步升级）…",
    };
  }
}

export const updater = new UpdaterService();

import type {
  M1Overview,
  M3FleetStatus,
  PingInfo,
  V2DeviceDirectoryEntry,
  V2HomeConfigureRelayInput,
  V2HomeDevicesPage,
  V2HomeMode,
  V2HomeModeChoice,
  V2HomePairingPayload,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2LegacyPendingRevocation,
  V2OnboardingSetHomeModeInput,
  V2OnboardingStatus,
  V2Project,
  V2RemoteHomeTarget,
  V2RevocationStep,
  V2RevokeTargetSource,
  V2Session,
} from "../shared/types";
import { errorText } from "./errors";

export type HomePillTone = "ok" | "warn" | "danger" | "idle";

export interface SidebarHomePill {
  tone: HomePillTone;
  label: string;
  detail: string;
  showAlertBadge: boolean;
}

/**
 * Returns true when the workspace only contains the untouched `wovrad` bootstrap seed
 * (`proj-default` + empty `main` session, with no user turns/graphs/memories).
 */
export function isUnusedSeedWorkspace(
  projects: V2Project[],
  sessions: V2Session[],
  overview: M1Overview | null
): boolean {
  const onlySeedProject =
    projects.length === 0 ||
    (projects.length === 1 && projects[0].project_id === "proj-default");
  if (!onlySeedProject) return false;

  const onlySeedSession =
    sessions.length === 0 ||
    (sessions.length === 1 &&
      sessions[0].session_id === "main" &&
      sessions[0].last_turn_at_ms === null);
  if (!onlySeedSession) return false;

  if (overview && (overview.graphs.length > 0 || overview.memories.length > 0)) {
    return false;
  }
  return true;
}

export interface AutoShowLandingInput {
  onboarding: V2OnboardingStatus | null;
  projects: V2Project[];
  sessions: V2Session[];
  overview: M1Overview | null;
  pairedRemote: boolean;
  installKind?: "fresh" | "migrated_existing";
}

/**
 * Determines whether the 3-step Landing overlay should auto-open at startup:
 * - Completed onboarding or `paired-remote` mode: never auto-opens.
 * - Pre-Phase-4 upgraded user (`installKind === "migrated_existing"`): never auto-blocks;
 *   existing users can reopen Landing anytime from Settings or the Sidebar capsule.
 * - Genuine fresh install (`installKind === "fresh"`): auto-opens while `!onboarding.completed`,
 *   even though `wovrad` seeds `proj-default` on empty HOME, and continues to open on restarts
 *   until onboarding is completed.
 * - Fallback when `installKind` is absent: auto-opens only on an untouched seed workspace
 *   with `auth_mode === "uninitialized"`.
 */
export function shouldAutoShowLanding(input: AutoShowLandingInput): boolean {
  const { onboarding, projects, sessions, overview, pairedRemote, installKind } = input;
  if (pairedRemote || !onboarding || onboarding.completed) return false;
  if (installKind === "migrated_existing") return false;
  if (installKind === "fresh") return true;
  return (
    onboarding.auth_mode === "uninitialized" &&
    isUnusedSeedWorkspace(projects, sessions, overview)
  );
}

/**
 * Matches `wovra_net::security_code(home_cert_fp)`:
 * 5 groups of 4 uppercase hex characters (20 hex chars total, 24 chars with hyphens).
 * Distinct from the 6-digit numeric pairing approval PIN shown during interactive pairing.
 */
export function formatSecurityCode(homeCertFp: string | null | undefined): string {
  if (!homeCertFp) return "";
  const clean = homeCertFp.trim().toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(clean)) return "";
  const head = clean.slice(0, 20);
  return head.match(/.{1,4}/g)?.join("-") ?? "";
}

/**
 * Computes a stable identity key for the active account/login session so device directories,
 * revocation confirmations, and async responses never cross account or login boundaries.
 * Prefers the server-issued non-secret `login_epoch` whenever present.
 */
export function deriveAccountScopeKey(onboarding: V2OnboardingStatus | null): string {
  if (!onboarding) return "unknown";
  const epoch = onboarding.login_epoch ?? onboarding.account?.login_epoch;
  const acc = onboarding.account;
  if (!acc) return `${onboarding.auth_mode}|none|${epoch ?? "null"}`;
  return [
    onboarding.auth_mode,
    epoch ?? "no-epoch",
    acc.account_id,
    String(acc.signed_in_at_ms),
    acc.session,
    acc.service.kind,
    acc.service.kind === "http" ? acc.service.url : (acc.service.path ?? ""),
  ].join("|");
}

/**
 * Merges ONLY probe fields (`providers`, `import_sources`) from a slow `include_probes: true`
 * response into the latest `V2OnboardingStatus`, preventing stale auth/home snapshots from
 * overwriting newer state transitions.
 */
export function mergeOnboardingProbesOnly(
  current: V2OnboardingStatus | null,
  probed: V2OnboardingStatus
): V2OnboardingStatus {
  if (!current) return probed;
  return {
    ...current,
    ...(probed.providers !== undefined ? { providers: probed.providers } : {}),
    ...(probed.import_sources !== undefined ? { import_sources: probed.import_sources } : {}),
  };
}

/** Picks an available default Home mode (never defaulting to an unavailable card like local on paired-remote). */
export function pickInitialHomeMode(
  onboarding: V2OnboardingStatus | null,
  choices: V2HomeModeChoice[]
): V2HomeMode {
  if (onboarding?.home_mode) {
    const match = choices.find((c) => c.home_mode === onboarding.home_mode);
    if (!match || match.available) return onboarding.home_mode;
  }
  const recommended = choices.find((c) => c.recommended && c.available);
  if (recommended) return recommended.home_mode;
  const firstAvailable = choices.find((c) => c.available);
  return firstAvailable?.home_mode ?? "remote_self_hosted_home";
}

/** Returns true only when this daemon can currently manage local Home relay & pairing offers. */
export function canManageLocalHomeControls(homeStatus: V2HomeStatus | null): boolean {
  if (!homeStatus) return false;
  if (homeStatus.daemon_role_mode === "paired-remote") return false;
  return homeStatus.home_mode === null || homeStatus.home_mode === "local_embedded_home";
}

export interface DevicesPageEpochCheck {
  ok: boolean;
  reason?: "onboarding_unloaded" | "epoch_mismatch";
  epoch: string | null;
}

/**
 * Strictly validates that EVERY `v2.home.devices` page (first page, full refresh, AND append)
 * matches the currently displayed `onboarding` login epoch (distinguishing `onboarding === null`
 * unloaded state from explicit signed-out `login_epoch === null`).
 */
export function checkDevicesPageEpoch(params: {
  onboarding: V2OnboardingStatus | null;
  pageLoginEpoch: string | null | undefined;
  previousDirectoryEpoch: string | null | undefined;
  append: boolean;
}): DevicesPageEpochCheck {
  const { onboarding, pageLoginEpoch, previousDirectoryEpoch, append } = params;
  if (!onboarding) {
    return { ok: false, reason: "onboarding_unloaded", epoch: null };
  }
  const expectedEpoch: string | null =
    onboarding.login_epoch ?? onboarding.account?.login_epoch ?? null;
  const pageEpoch: string | null = pageLoginEpoch ?? null;
  if (pageEpoch !== expectedEpoch) {
    return { ok: false, reason: "epoch_mismatch", epoch: pageEpoch };
  }
  if (append && previousDirectoryEpoch !== undefined && pageEpoch !== previousDirectoryEpoch) {
    return { ok: false, reason: "epoch_mismatch", epoch: pageEpoch };
  }
  return { ok: true, epoch: pageEpoch };
}

export interface IssuedPairingEndpoints {
  homeCertFp: string;
  syncAddr: string;
  relayUrl: string;
  homeRouteId: string;
  hasRelay: boolean;
}

/**
 * Extracts the exact endpoints & cert fingerprint actually embedded inside an issued
 * `V2HomePairingPayload`. Used to compare against live `V2HomeStatus` without falsely
 * invalidating a valid LAN-only fallback invite when a relay is enabled-but-unreachable.
 */
export function extractIssuedPairingEndpoints(
  payload: V2HomePairingPayload
): IssuedPairingEndpoints | null {
  const homeCertFp = (payload.home_cert_fp ?? "").trim().toLowerCase();
  try {
    const qr = JSON.parse(payload.qr_payload) as {
      endpoints?: {
        sync_addr?: string;
        relay?: { relay_url?: string; home_route_id?: string } | null;
      };
    };
    const syncAddr = (qr.endpoints?.sync_addr ?? "").trim();
    const relayUrl = (qr.endpoints?.relay?.relay_url ?? "").trim();
    const homeRouteId = (qr.endpoints?.relay?.home_route_id ?? "").trim();
    return {
      homeCertFp,
      syncAddr,
      relayUrl,
      homeRouteId,
      hasRelay: Boolean(relayUrl),
    };
  } catch {
    return null;
  }
}

/**
 * Validates whether an issued `V2HomePairingPayload` is still usable against live `homeStatus`
 * and `nowMs`:
 * - Enforces exact expiry (`nowMs < expires_at_ms`).
 * - Always checks Home running state, cert fingerprint, and `sync_addr`.
 * - If the issued invite included a relay ticket (`hasRelay`), strictly checks relay enabled,
 *   URL, and `home_route_id`.
 * - If the issued invite is a LAN-only fallback (`!hasRelay`, e.g. relay enabled but currently
 *   `ERR_RELAY_UNAVAILABLE`), does NOT falsely invalidate it due to `homeStatus.relay.enabled`.
 */
export function isPairingPayloadUsable(
  payload: V2HomePairingPayload | null,
  homeStatus: V2HomeStatus | null,
  nowMs = Date.now()
): { usable: boolean; reason: "none" | "expired" | "route_changed"; remainingSecs: number } {
  if (!payload) return { usable: false, reason: "none", remainingSecs: 0 };
  const remainingMs = payload.expires_at_ms - nowMs;
  if (remainingMs <= 0) {
    return { usable: false, reason: "expired", remainingSecs: 0 };
  }
  const issued = extractIssuedPairingEndpoints(payload);
  if (!issued) {
    return { usable: false, reason: "route_changed", remainingSecs: 0 };
  }
  if (homeStatus) {
    if (!homeStatus.home.running) {
      return { usable: false, reason: "route_changed", remainingSecs: 0 };
    }
    const liveFp = (homeStatus.home.home_cert_fp ?? "").trim().toLowerCase();
    if (liveFp && issued.homeCertFp && liveFp !== issued.homeCertFp) {
      return { usable: false, reason: "route_changed", remainingSecs: 0 };
    }
    const liveSyncAddr = (homeStatus.home.sync_addr ?? "").trim();
    if (issued.syncAddr && liveSyncAddr && liveSyncAddr !== issued.syncAddr) {
      return { usable: false, reason: "route_changed", remainingSecs: 0 };
    }
    if (issued.hasRelay) {
      const liveRelayEnabled = Boolean(homeStatus.relay?.enabled);
      const liveRelayUrl = (homeStatus.relay?.url ?? "").trim();
      const liveRouteId = (homeStatus.relay?.home_route_id ?? "").trim();
      if (
        !liveRelayEnabled ||
        liveRelayUrl !== issued.relayUrl ||
        (issued.homeRouteId && liveRouteId !== issued.homeRouteId)
      ) {
        return { usable: false, reason: "route_changed", remainingSecs: 0 };
      }
    }
  }
  return {
    usable: true,
    reason: "none",
    remainingSecs: Math.ceil(remainingMs / 1000),
  };
}

export type LocalRelayIntent = "unchanged" | "remove" | "disable" | "enable";

export interface LocalHomeSavePlan {
  /** Single atomic `v2.onboarding.set_home_mode` payload applied under one daemon lock with full CA rollback. */
  setModeInput: V2OnboardingSetHomeModeInput;
  /** The optional relay patch embedded inside `setModeInput.relay` (null when unchanged). */
  relayInput: V2HomeConfigureRelayInput | null;
}

/**
 * Plans Step 2 local Home + blind relay persistence as ONE atomic `v2.onboarding.set_home_mode`
 * request so that even when switching back from `remote_self_hosted_home`, clearing/disabling/replacing
 * a relay happens inside the daemon's single lifecycle lock with 0 dials to any old relay and
 * full rollback (including original own CA) on failure.
 */
export function planLocalHomeSave(params: {
  currentHomeStatus: V2HomeStatus | null;
  lanAccess: boolean;
  relayIntent: LocalRelayIntent;
  relayUrl: string;
  relayCaPem: string;
  relayLoopback: boolean;
  relayAutostart: boolean;
}): LocalHomeSavePlan {
  const {
    currentHomeStatus,
    lanAccess,
    relayIntent,
    relayUrl,
    relayCaPem,
    relayLoopback,
    relayAutostart,
  } = params;
  const currentRelay = currentHomeStatus?.relay ?? null;
  const trimmedUrl = relayUrl.trim();
  const trimmedCa = relayCaPem.trim();

  let relayInput: V2HomeConfigureRelayInput | null = null;
  if (relayIntent === "remove") {
    if (currentRelay !== null) {
      relayInput = { relay_url: null };
    }
  } else if (relayIntent === "disable") {
    if (currentRelay !== null && currentRelay.enabled) {
      relayInput = { enabled: false, start_home: false };
    }
  } else if (relayIntent === "enable") {
    if (trimmedUrl) {
      const sameUrl = currentRelay?.url === trimmedUrl;
      relayInput = {
        relay_url: trimmedUrl,
        ...(trimmedCa
          ? { relay_ca_pem: trimmedCa }
          : !sameUrl && currentRelay?.own_ca
            ? { relay_ca_pem: null }
            : {}),
        allow_insecure_loopback: relayLoopback,
        enabled: true,
        start_home: relayAutostart,
      };
    } else if (currentRelay !== null) {
      // Explicit enable with cleared URL removes relay cleanly rather than reviving old URL.
      relayInput = { relay_url: null };
    }
  }

  return {
    relayInput,
    setModeInput: {
      home_mode: "local_embedded_home",
      lan_access: lanAccess,
      ...(relayInput ? { relay: relayInput } : {}),
    },
  };
}

/** Computes the Sidebar bottom Home & Blind Relay status pill state. */
export function deriveSidebarHomePill(params: {
  homeStatus: V2HomeStatus | null;
  homeStatusError?: string | null;
  onboarding: V2OnboardingStatus | null;
  fleet: M3FleetStatus | null;
  ping: PingInfo | null;
  connected: boolean;
  connectionError: string | null;
}): SidebarHomePill {
  const { homeStatus, homeStatusError, onboarding, fleet, ping, connected, connectionError } = params;
  const onlineRunners = fleet?.runners.filter((r) => r.online).length ?? 0;
  const m3ModeAlert =
    fleet?.home_mode === "restored_read_only" || fleet?.home_mode === "sealed";

  if (connectionError) {
    return {
      tone: "danger",
      label: "Home 连接中断",
      detail: connectionError,
      showAlertBadge: true,
    };
  }
  if (!connected) {
    return {
      tone: "idle",
      label: "正在连接 Home…",
      detail: "正在等待本地 wovrad 响应",
      showAlertBadge: false,
    };
  }
  if (m3ModeAlert) {
    return {
      tone: "warn",
      label: fleet?.home_mode === "sealed" ? "Home 已封存" : "Home 恢复只读",
      detail: "点击查看多机 Fleet 恢复状态",
      showAlertBadge: true,
    };
  }
  if (homeStatusError) {
    return {
      tone: "warn",
      label: "Home 状态读取失败",
      detail: describeOnboardingError(homeStatusError),
      showAlertBadge: true,
    };
  }
  if (!homeStatus) {
    return {
      tone: "idle",
      label:
        ping?.daemonRoleMode === "paired-remote"
          ? "远端 Home · 读取中…"
          : "正在读取 Home 状态…",
      detail: "等待获取 Home 与盲中继实时状态",
      showAlertBadge: false,
    };
  }

  const activation = homeStatus.home_activation.state;
  const remoteLink = homeStatus.remote?.link.state ?? null;
  const remoteError = homeStatus.remote?.link.error ?? homeStatus.error ?? null;

  if (activation === "revoked" || remoteLink === "revoked") {
    return {
      tone: "danger",
      label: "远程 Home · 设备已吊销",
      detail: "该设备已被远端 Home 撤销访问权限，需重新配对",
      showAlertBadge: true,
    };
  }

  if (homeStatus.home_mode === "remote_self_hosted_home") {
    const hasLanRoute = Boolean(
      homeStatus.remote?.routes?.lan || homeStatus.remote?.target.lan_addr
    );
    const hasRelayRoute = Boolean(
      homeStatus.remote?.routes?.relay || homeStatus.remote?.target.relay_url
    );
    if (homeStatus.connection_state === "relay_connected") {
      return {
        tone: "ok",
        label: "远程 Home · 盲中继",
        detail: "通过零信任盲中继连接自有远程 Home",
        showAlertBadge: false,
      };
    }
    if (homeStatus.connection_state === "lan_ready") {
      return {
        tone: "ok",
        label: "远程 Home · 局域网",
        detail: "通过局域网直连自有远程 Home",
        showAlertBadge: false,
      };
    }
    if (activation === "connecting" || remoteLink === "connecting") {
      return {
        tone: "warn",
        label: "远程 Home · 连接中",
        detail: "正在尝试局域网与盲中继路由",
        showAlertBadge: false,
      };
    }
    if (activation === "needs_relaunch") {
      return {
        tone: "warn",
        label: "远程 Home · 需重启模式",
        detail: "需以 paired-remote 角色和独立状态目录重启后连接远端 Home",
        showAlertBadge: true,
      };
    }
    if (activation === "needs_pairing" || remoteLink === "pairing_required") {
      return {
        tone: "warn",
        label: "远程 Home · 待配对",
        detail: "请先完成 6 位数字配对确认",
        showAlertBadge: true,
      };
    }
    if (homeStatus.connection_state === "relay_error" || remoteLink === "error") {
      return {
        tone: "danger",
        label:
          hasLanRoute && !hasRelayRoute ? "远程 Home · 局域网断线" : "远程 Home · 连接异常",
        detail: remoteError ? describeOnboardingError(remoteError) : "无法连接远端 Home",
        showAlertBadge: true,
      };
    }
    if (hasLanRoute && !hasRelayRoute) {
      return {
        tone: remoteError ? "danger" : "warn",
        label: "远程 Home · 局域网未连",
        detail: remoteError
          ? describeOnboardingError(remoteError)
          : "仅配置了局域网地址，当前未连上远端 Home",
        showAlertBadge: Boolean(remoteError),
      };
    }
    return {
      tone: "warn",
      label: "远程 Home · 未配置路由",
      detail: "点击配置局域网地址或盲中继",
      showAlertBadge: false,
    };
  }

  // Local embedded / standalone Home
  if (homeStatus.connection_state === "relay_connected") {
    return {
      tone: "ok",
      label: "本机 Home · 盲中继已连",
      detail: homeStatus.relay?.url
        ? `盲中继已连接 (${homeStatus.relay.url})，中继不可读内容`
        : "零信任盲中继已连接",
      showAlertBadge: false,
    };
  }
  if (homeStatus.connection_state === "lan_ready") {
    return {
      tone: "ok",
      label:
        onlineRunners > 0
          ? `本机 Home · 局域网 (${onlineRunners} 节点)`
          : "本机 Home · 局域网就绪",
      detail: homeStatus.home.sync_addr
        ? `局域网监听 ${homeStatus.home.sync_addr}`
        : "局域网配对与同步已就绪",
      showAlertBadge: false,
    };
  }
  if (homeStatus.connection_state === "relay_error") {
    const connecting =
      homeStatus.error === "ERR_RELAY_CONNECTING" ||
      homeStatus.relay?.link?.state === "connecting";
    return {
      tone: connecting ? "warn" : "danger",
      label: connecting ? "本机 Home · 中继连接中" : "本机 Home · 中继异常",
      detail: homeStatus.error ? describeOnboardingError(homeStatus.error) : "盲中继连接失败",
      showAlertBadge: !connecting,
    };
  }
  if (onboarding?.auth_mode === "offline_local") {
    return {
      tone: "ok",
      label: "仅本地离线",
      detail: "离线工作模式，无外网账号与中继依赖",
      showAlertBadge: false,
    };
  }
  return {
    tone: "warn",
    label: "本机 Home · 未配中继",
    detail: "仅本机可用；点击配置盲中继以跨网访问",
    showAlertBadge: false,
  };
}

// ------------------------------------------------------------------ Pairing Offer / QR v2 Parser

const MAX_OFFER_TEXT_BYTES = 256 * 1024;
const HOME_ROLES = new Set(["embedded_home", "standalone_home"]);

// Strict base64url-no-pad decoder -> 32-byte Ed25519 public key (mirrors `wovra_net::pairing_offer::pubkey_bytes`).
const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function decodeEd25519PubkeyBase64UrlNoPad(raw: string): Uint8Array | null {
  // 32 bytes encoded in base64url without padding is ALWAYS exactly 43 characters.
  if (raw.length !== 43 || !/^[A-Za-z0-9_-]{43}$/.test(raw)) return null;
  const out = new Uint8Array(32);
  let outIdx = 0;
  for (let i = 0; i < 40; i += 4) {
    const a = B64URL_ALPHABET.indexOf(raw[i]);
    const b = B64URL_ALPHABET.indexOf(raw[i + 1]);
    const c = B64URL_ALPHABET.indexOf(raw[i + 2]);
    const d = B64URL_ALPHABET.indexOf(raw[i + 3]);
    out[outIdx++] = (a << 2) | (b >> 4);
    out[outIdx++] = ((b & 0x0f) << 4) | (c >> 2);
    out[outIdx++] = ((c & 0x03) << 6) | d;
  }
  // Final 3 chars encode 2 bytes (18 bits -> 16 data bits + 2 zero trailing bits).
  const a = B64URL_ALPHABET.indexOf(raw[40]);
  const b = B64URL_ALPHABET.indexOf(raw[41]);
  const c = B64URL_ALPHABET.indexOf(raw[42]);
  if ((c & 0x03) !== 0) return null; // Non-canonical trailing bits rejected just like Rust URL_SAFE_NO_PAD!
  out[30] = (a << 2) | (b >> 4);
  out[31] = ((b & 0x0f) << 4) | (c >> 2);
  return out;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous FIPS 180-4 SHA-256 hex digest for pure renderer/test `key_owns_route` verification. */
export function sha256HexBytes(input: Uint8Array): string {
  const len = input.length;
  const totalLen = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(totalLen);
  buf.set(input);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  view.setUint32(totalLen - 8, bitLenHi, false);
  view.setUint32(totalLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, "0")).join("");
}

function isValidDeviceId(id: string): boolean {
  return id.length > 0 && id.length <= 128 && /^[A-Za-z0-9._-]+$/.test(id);
}

function isValidHostPort(addr: string): boolean {
  const s = addr.trim();
  if (!s || s.length > 256 || /\s/.test(s)) return false;
  if (s.startsWith("[")) {
    const close = s.indexOf("]");
    if (close < 2 || s[close + 1] !== ":") return false;
    const port = Number(s.slice(close + 2));
    return Number.isInteger(port) && port >= 1 && port <= 65535;
  }
  const colon = s.lastIndexOf(":");
  if (colon <= 0) return false;
  const host = s.slice(0, colon);
  const port = Number(s.slice(colon + 1));
  return host.length > 0 && !host.includes(":") && Number.isInteger(port) && port >= 1 && port <= 65535;
}

export interface ParsedPairingOfferDraft {
  /** Always contains complete normalized fields (empty/undefined when absent in this offer). */
  target: {
    device_id: string;
    display_name: string;
    home_cert_fp: string;
    lan_addr: string;
    relay_url: string;
  };
  securityCode: string;
  accountId: string | null;
  expiresAtMs: number;
  isBareQr: boolean;
  requiresDeviceId: boolean;
}

/**
 * Strictly validates a pasted `PairingOffer` v1 JSON or bare `QrPayloadV2` v2 JSON,
 * mirroring `wovra_net::pairing_offer::ParsedOffer::parse` and `QrPayloadV2::validate`.
 *
 * - Reads real wire field `endpoints.sync_addr` (plus `endpoints.pairing_addr` & `endpoints.relay`).
 * - Rejects expired invites (`nowMs >= expires_at_ms`), wrong versions, missing/invalid
 *   `home_cert_fp`, invalid host:port, and conflated relay tickets.
 * - Returns complete replacement fields (never partial) so pasting offer B after offer A
 *   cannot inherit stale device/LAN/relay/loopback/CA values from A.
 */
export function parsePairingOfferPayload(
  raw: string,
  nowMs = Date.now()
): { ok: true; data: ParsedPairingOfferDraft } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, error: "请粘贴配对载荷 JSON" };
  if (new TextEncoder().encode(trimmed).byteLength > MAX_OFFER_TEXT_BYTES) {
    return { ok: false, error: "配对载荷超出 256 KiB 大小上限" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, error: "配对载荷不是合法 JSON，请完整复制后再粘贴" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "配对载荷结构无效" };
  }

  const root = parsed as Record<string, unknown>;
  let isBareQr = true;
  let accountId: string | null = null;
  let deviceId = "";
  let displayName = "";
  let homeLanFallback = "";
  let homePubkeyBytes: Uint8Array | null = null;
  let qrObj: Record<string, unknown>;

  if ("kind" in root) {
    isBareQr = false;
    if (root.kind !== "wovra.pairing_offer" || root.v !== 1) {
      return {
        ok: false,
        error: "不支持的配对载荷类型或版本（需要 kind=wovra.pairing_offer 且 v=1）",
      };
    }
    if (root.account_id !== undefined && root.account_id !== null) {
      if (typeof root.account_id !== "string") {
        return { ok: false, error: "配对载荷中的 account_id 格式无效" };
      }
      accountId = root.account_id;
    }
    if (!root.home || typeof root.home !== "object" || Array.isArray(root.home)) {
      return { ok: false, error: "配对载荷缺少 home 设备信息" };
    }
    const home = root.home as Record<string, unknown>;
    if (typeof home.device_id !== "string" || !isValidDeviceId(home.device_id)) {
      return { ok: false, error: "配对载荷中的 home.device_id 无效" };
    }
    if (typeof home.display_name !== "string" || !home.display_name.trim()) {
      return { ok: false, error: "配对载荷中的 home.display_name 无效" };
    }
    if (typeof home.role !== "string" || !HOME_ROLES.has(home.role)) {
      return { ok: false, error: "只有 Home 角色设备才能发出配对载荷" };
    }
    if (home.ed25519_pubkey !== undefined && home.ed25519_pubkey !== null) {
      if (typeof home.ed25519_pubkey !== "string") {
        return { ok: false, error: "配对载荷中的 home.ed25519_pubkey 格式无效" };
      }
      const decoded = decodeEd25519PubkeyBase64UrlNoPad(home.ed25519_pubkey);
      if (!decoded) {
        return {
          ok: false,
          error: "配对载荷中的 home.ed25519_pubkey 不是有效的 32 字节 Base64URL 公钥",
        };
      }
      homePubkeyBytes = decoded;
    }
    deviceId = home.device_id;
    displayName = home.display_name.trim();
    if (Array.isArray(home.lan_addrs)) {
      for (const a of home.lan_addrs) {
        if (typeof a !== "string" || !isValidHostPort(a)) {
          return { ok: false, error: "配对载荷中的 home.lan_addrs 包含非法地址" };
        }
      }
      if (typeof home.lan_addrs[0] === "string") {
        homeLanFallback = home.lan_addrs[0].trim();
      }
    }
    if (!root.qr || typeof root.qr !== "object" || Array.isArray(root.qr)) {
      return { ok: false, error: "配对载荷缺少 v2 二维码字段 (qr)" };
    }
    qrObj = root.qr as Record<string, unknown>;
  } else {
    qrObj = root;
  }

  // Validate QrPayloadV2 strictly (matching crates/wovra-net/src/pairing.rs)
  if (qrObj.v !== 2) {
    return { ok: false, error: "配对二维码版本无效（需要 v=2 的 QrPayloadV2）" };
  }
  if (typeof qrObj.workspace_id !== "string" || !qrObj.workspace_id.trim()) {
    return { ok: false, error: "配对二维码缺少 workspace_id" };
  }
  const fpRaw =
    typeof qrObj.home_cert_fp === "string" ? qrObj.home_cert_fp.trim().toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(fpRaw)) {
    return { ok: false, error: "配对载荷缺少合法的 64 位 SHA-256 证书指纹 (home_cert_fp)" };
  }
  const inviteToken = typeof qrObj.invite_token === "string" ? qrObj.invite_token.trim() : "";
  if (!inviteToken) {
    return { ok: false, error: "配对二维码缺少 invite_token" };
  }
  const expiresAtMs = typeof qrObj.expires_at_ms === "number" ? qrObj.expires_at_ms : NaN;
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
    return { ok: false, error: "配对二维码缺少合法的过期时间戳 (expires_at_ms)" };
  }
  if (nowMs >= expiresAtMs) {
    return { ok: false, error: "该配对二维码/载荷已过期，请在 Home 端重新生成" };
  }

  if (!qrObj.endpoints || typeof qrObj.endpoints !== "object" || Array.isArray(qrObj.endpoints)) {
    return { ok: false, error: "配对二维码缺少 endpoints 字段" };
  }
  const endpoints = qrObj.endpoints as Record<string, unknown>;
  const pairingAddr =
    typeof endpoints.pairing_addr === "string" ? endpoints.pairing_addr.trim() : "";
  const syncAddr = typeof endpoints.sync_addr === "string" ? endpoints.sync_addr.trim() : "";
  if (!isValidHostPort(pairingAddr) || !isValidHostPort(syncAddr)) {
    return { ok: false, error: "配对二维码缺少合法的 endpoints.pairing_addr / endpoints.sync_addr" };
  }

  let relayUrl = "";
  const hasRelay = endpoints.relay !== undefined && endpoints.relay !== null;
  const routeTicket =
    typeof qrObj.pairing_route_ticket === "string" ? qrObj.pairing_route_ticket.trim() : "";
  if (hasRelay) {
    if (typeof endpoints.relay !== "object" || Array.isArray(endpoints.relay)) {
      return { ok: false, error: "配对二维码中的 endpoints.relay 结构无效" };
    }
    const relayObj = endpoints.relay as Record<string, unknown>;
    if (
      typeof relayObj.relay_url !== "string" ||
      !relayObj.relay_url.trim() ||
      typeof relayObj.home_route_id !== "string" ||
      !relayObj.home_route_id.trim()
    ) {
      return { ok: false, error: "配对二维码中的 endpoints.relay 缺少 relay_url 或 home_route_id" };
    }
    if (!routeTicket || routeTicket === inviteToken) {
      return { ok: false, error: "配对二维码中的盲中继路由票据缺失或与 invite_token 混用" };
    }
    // Mirror `wovra_net::pairing_offer::key_owns_route`: relay home_route_id must match sha256(ed25519_pubkey).
    if (homePubkeyBytes && sha256HexBytes(homePubkeyBytes) !== relayObj.home_route_id.trim()) {
      return {
        ok: false,
        error: "配对载荷中的盲中继路由标识 (home_route_id) 与发出方 Home 公钥不匹配",
      };
    }
    relayUrl = relayObj.relay_url.trim();
  } else if (qrObj.pairing_route_ticket !== undefined && qrObj.pairing_route_ticket !== null) {
    return { ok: false, error: "配对二维码未包含中继端点，但携带了多余的 pairing_route_ticket" };
  }

  const lanAddr = syncAddr || homeLanFallback;

  return {
    ok: true,
    data: {
      target: {
        device_id: deviceId,
        display_name: displayName,
        home_cert_fp: fpRaw,
        lan_addr: lanAddr,
        relay_url: relayUrl,
      },
      securityCode: formatSecurityCode(fpRaw),
      accountId,
      expiresAtMs,
      isBareQr,
      requiresDeviceId: !deviceId,
    },
  };
}

export interface RemoteTargetFormValues {
  deviceId: string;
  displayName: string;
  homeCertFp: string;
  lanAddr: string;
  relayUrl: string;
  allowInsecureLoopback: boolean;
  relayCaPem: string;
}

/**
 * Completely replaces all remote Home form fields from a newly parsed offer/QR so a second
 * pasted offer B can NEVER inherit stale device/LAN/relay/loopback/CA settings from offer A.
 * Preserves previously saved CA / loopback permission ONLY when the parsed target points to
 * the exact same `home_cert_fp` AND the exact same `relay_url` as `existingSavedTarget`.
 */
export function applyParsedRemoteOffer(
  parsed: ParsedPairingOfferDraft,
  existingSavedTarget: V2RemoteHomeTarget | null | undefined
): RemoteTargetFormValues {
  const sameSavedTarget =
    Boolean(existingSavedTarget) &&
    existingSavedTarget!.home_cert_fp.trim().toLowerCase() === parsed.target.home_cert_fp &&
    (existingSavedTarget!.relay_url ?? "") === parsed.target.relay_url;

  return {
    deviceId: parsed.target.device_id,
    displayName: parsed.target.display_name,
    homeCertFp: parsed.target.home_cert_fp,
    lanAddr: parsed.target.lan_addr,
    relayUrl: parsed.target.relay_url,
    allowInsecureLoopback: sameSavedTarget
      ? Boolean(existingSavedTarget?.allow_insecure_loopback)
      : false,
    relayCaPem: sameSavedTarget ? (existingSavedTarget?.relay_ca_pem ?? "") : "",
  };
}

/** Derives the exact provenance scope (`home` / `account` / `both`) for a directory row. */
export function deriveDeviceTargetSource(
  sources: string[],
  device: Pick<V2DeviceDirectoryEntry, "ed25519_pubkey">
): V2RevokeTargetSource {
  const hasHome = sources.includes("home");
  const hasAccount = sources.includes("account");
  if (hasHome && hasAccount && Boolean(device.ed25519_pubkey)) return "both";
  if (hasHome) return "home";
  return "account";
}

/**
 * Stable per-row identity distinguishing conflicting Ed25519 keys AND dual-keyless rows
 * (`Home phone/null` vs `Account phone/null`) on the same `device_id`.
 */
export function deviceRowKey(
  device: Pick<V2DeviceDirectoryEntry, "device_id" | "ed25519_pubkey">,
  sources?: string[]
): string {
  const scope = sources ? deriveDeviceTargetSource(sources, device) : "";
  return scope
    ? `${device.device_id}\0${device.ed25519_pubkey ?? ""}\0${scope}`
    : `${device.device_id}\0${device.ed25519_pubkey ?? ""}`;
}

export interface DirectoryDeviceRow {
  device: V2DeviceDirectoryEntry;
  sources: string[];
  targetSource: V2RevokeTargetSource;
  rowKey: string;
}

/** Builds typed directory rows with isolated per-row provenance & source-bound row keys. */
export function buildDirectoryRows(
  page: Pick<V2HomeDevicesPage, "devices" | "known_from" | "device_sources">
): DirectoryDeviceRow[] {
  const perRow =
    Array.isArray(page.device_sources) && page.device_sources.length === page.devices.length
      ? page.device_sources
      : null;
  return page.devices.map((device, idx) => {
    const rawSrc = perRow ? perRow[idx] : (page.known_from[device.device_id] ?? []);
    const sources = Array.isArray(rawSrc) ? [...rawSrc] : [];
    const targetSource = deriveDeviceTargetSource(sources, device);
    return {
      device,
      sources,
      targetSource,
      rowKey: deviceRowKey(device, sources),
    };
  });
}

/**
 * Extracts per-row provenance tags (`home`, `account`, `this_device`, `key_conflict`) keyed by
 * `deviceRowKey(device, sources)` so conflicting and dual-keyless rows NEVER share or merge sources.
 */
export function extractPageRowSources(
  page: Pick<V2HomeDevicesPage, "devices" | "known_from" | "device_sources">
): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const row of buildDirectoryRows(page)) {
    out[row.rowKey] = row.sources;
  }
  return out;
}

/**
 * Matches a revocation receipt against a specific directory row on
 * `(login_epoch, device_id, ed25519_pubkey, target_source)`.
 * A keyless receipt (missing `ed25519_pubkey` field) NEVER matches a `key_conflict` row or a non-Home row.
 */
export function doesRevocationReportMatchDevice(
  device: Pick<V2DeviceDirectoryEntry, "device_id" | "ed25519_pubkey">,
  rowSources: string[],
  report: V2HomeRevokeDeviceResult | null,
  currentLoginEpoch?: string | null
): boolean {
  if (!report || report.device_id !== device.device_id) return false;
  if (currentLoginEpoch !== undefined && (report.login_epoch ?? null) !== currentLoginEpoch) {
    return false;
  }
  const rowSource = deriveDeviceTargetSource(rowSources, device);
  if (report.target_source) {
    if (report.target_source === "home" && !rowSources.includes("home")) return false;
    if (report.target_source === "account" && !rowSources.includes("account")) return false;
    if (report.target_source === "home" && rowSource === "account") return false;
    if (report.target_source === "account" && rowSource === "home") return false;
  }
  const hasConflict = rowSources.includes("key_conflict");
  if (report.ed25519_pubkey !== undefined) {
    if ((report.ed25519_pubkey ?? null) !== (device.ed25519_pubkey ?? null)) return false;
    if (report.ed25519_pubkey === null && hasConflict && !report.target_source) {
      return false;
    }
    return true;
  }
  if (hasConflict) return false;
  return rowSources.includes("home");
}

/**
 * Decides whether an incoming `home.devices_changed` push receipt should update the currently
 * displayed revocation receipt, strictly checking `(login_epoch, device_id, ed25519_pubkey, target_source)`.
 */
export function shouldUpdateRevocationReport(
  prev: V2HomeRevokeDeviceResult | null,
  incoming: V2HomeRevokeDeviceResult,
  currentLoginEpoch: string | null
): boolean {
  if ((incoming.login_epoch ?? null) !== currentLoginEpoch) return false;
  if (!prev) return true;
  if (prev.device_id !== incoming.device_id) return false;
  if (prev.ed25519_pubkey !== undefined || incoming.ed25519_pubkey !== undefined) {
    if ((prev.ed25519_pubkey ?? null) !== (incoming.ed25519_pubkey ?? null)) return false;
  }
  if (prev.target_source && incoming.target_source && prev.target_source !== incoming.target_source) {
    return false;
  }
  return true;
}

/**
 * Distinguishes Home-confirmed device revocation from account-directory-only revocation.
 * Per backend invariant, ONLY Home decides whether a device may still access this Home.
 */
export function classifyDeviceRevocationBadge(
  device: V2DeviceDirectoryEntry,
  sources: string[],
  latestReport: V2HomeRevokeDeviceResult | null,
  currentLoginEpoch?: string | null
): "home_revoked" | "account_only_revoked" | "active" {
  if (
    latestReport &&
    latestReport.revoked === true &&
    latestReport.home === "revoked" &&
    doesRevocationReportMatchDevice(device, sources, latestReport, currentLoginEpoch)
  ) {
    return "home_revoked";
  }
  if (!device.revoked) return "active";
  if (sources.includes("home")) return "home_revoked";
  return "account_only_revoked";
}

/** Translates known Phase 4 backend error codes into clear Chinese hints while keeping exact codes. */
export function describeOnboardingError(err: unknown): string {
  const raw = errorText(err);
  if (raw.includes("ERR_ACCOUNT_CHANGED")) {
    return `账号登录状态在操作期间已变更，请刷新后重试 (${raw})`;
  }
  if (raw.includes("ERR_DEVICE_KEY_CONFLICT")) {
    return `该设备 ID 在 Home 与账号目录中对应不同的 Ed25519 公钥，请刷新列表并按明确公钥核对后再吊销 (${raw})`;
  }
  if (raw.includes("ERR_ACTIVE_TASKS_RUNNING")) {
    return `当前仍有运行中的任务，无法立即重启或切换 Home/盲中继，请等待任务完成后再试 (${raw})`;
  }
  if (raw.includes("ERR_RELAY_UNKNOWN")) {
    return `存在未记录明确地址的旧中继票据，无法自动确认中继撤销状态 (${raw})`;
  }
  if (raw.includes("ERR_RELAY_UNAVAILABLE")) {
    return `盲中继当前不可达或未响应，请检查网络与中继地址 (${raw})`;
  }
  if (raw.includes("ERR_RELAY_NOT_IN_USE")) {
    return `该历史盲中继当前未启用，待重新连接该中继后会自动确认撤销 (${raw})`;
  }
  if (raw.includes("ERR_RELAY_CA_INVALID")) {
    return `CA 证书格式无效（仅允许 X.509 PEM 公钥证书，严禁粘贴私钥） (${raw})`;
  }
  if (raw.includes("ERR_ENDPOINT_NOT_ALLOWED")) {
    return `端点地址不满足安全策略（生产中继须为 wss://，仅勾选回环调试才允许本机 ws://） (${raw})`;
  }
  if (raw.includes("ERR_CLOUD_HOME_NOT_CONFIGURED")) {
    return `当前版本尚未配置官方云端托管 Home 端点，请选择本机 Home 或自有远程 Home (${raw})`;
  }
  if (raw.includes("ERR_TRUST_BOUNDARY_NOT_ACCEPTED")) {
    return `云端托管 Home 需要先勾选确认信任边界披露 (${raw})`;
  }
  if (raw.includes("ERR_HOME_MODE_NEEDS_RELAUNCH")) {
    return `已记录远程 Home 目标，需以 paired-remote 角色重启桌面端并配置独立状态目录后激活 (${raw})`;
  }
  if (raw.includes("ERR_REMOTE_HOME_FINGERPRINT")) {
    return `远端 Home 证书指纹必须是 64 位 SHA-256 十六进制且与配对证书一致 (${raw})`;
  }
  if (raw.includes("ERR_REMOTE_HOME_NOT_PAIRED") || raw.includes("ERR_REMOTE_HOME_PAIR_AGAIN")) {
    return `本机尚未完成与该远端 Home 的配对（或原配对不含中继票据），请重新配对 (${raw})`;
  }
  if (raw.includes("ERR_CANNOT_REVOKE_SELF")) {
    return `不能吊销当前本机设备；如需退出请使用重置引导/登出 (${raw})`;
  }
  if (raw.includes("ERR_ACCOUNT_SERVICE_NOT_CONFIGURED")) {
    return `当前未配置远端账号服务，可直接跳过账号或纯离线使用 (${raw})`;
  }
  if (raw.includes("ERR_ACCOUNT_SESSION_EXPIRED")) {
    return `登录会话已过期，请重新登录 (${raw})`;
  }
  if (raw.includes("ERR_ALREADY_SIGNED_IN")) {
    return `当前已处于账号登录状态，如需切回离线模式请先执行重置引导 (${raw})`;
  }
  if (raw.includes("ERR_SECURE_STORAGE_UNAVAILABLE")) {
    return `系统安全存储（Keychain / 凭据管理器）不可用，拒绝以明文方式保存登录凭据 (${raw})`;
  }
  if (raw.includes("ERR_AUTH_ATTEMPT_INVALID") || raw.includes("ERR_AUTH_ATTEMPT_EXPIRED")) {
    return `当前登录尝试已失效或已使用，请重新发起登录 (${raw})`;
  }
  if (raw.includes("ERR_AUTH_URL_INVALID")) {
    return `授权页地址未通过安全源/路径校验，已拒绝打开 (${raw})`;
  }
  return raw;
}

export interface RevocationPartyRow {
  key: "home" | "relay" | "account";
  label: string;
  step: V2RevocationStep;
  statusText: string;
  tone: "ok" | "warn" | "danger" | "muted";
  error: string | null;
}

export interface RevocationBreakdown {
  confirmedRevoked: boolean;
  complete: boolean;
  reconfirmationRequired: boolean;
  hasLegacyPending: boolean;
  legacyPending: V2LegacyPendingRevocation[];
  statusKind: "home_revoked" | "account_only_complete" | "pending";
  badgeText: string;
  summaryText: string;
  statusBarText: string;
  unconfirmedRelayCount: number;
  unknownRelayCount: number;
  rows: RevocationPartyRow[];
}

export interface LegacyPendingSummary {
  key: string;
  needsHomeConfirm: boolean;
  needsAccountConfirm: boolean;
  hasPendingRelay: boolean;
  unconfirmedRelayCount: number;
  relayTicketLabels: string[];
  badgeText: string;
  detailText: string;
}

export function legacyPendingRowKey(item: V2LegacyPendingRevocation): string {
  return `${item.device_id}::${item.target_source ?? "none"}`;
}

export function describeLegacyPendingItem(item: V2LegacyPendingRevocation): LegacyPendingSummary {
  const unconfirmedRelays = (item.pending_relays ?? []).filter(
    (o) =>
      o.revoked_generation === null ||
      o.confirmed_generation === undefined ||
      o.confirmed_generation === null ||
      o.confirmed_generation < o.revoked_generation
  );
  const unconfirmedRelayCount =
    item.relay === "pending"
      ? Math.max(unconfirmedRelays.length, item.pending_relays_total ?? 0)
      : unconfirmedRelays.length;
  const relayTicketLabels = unconfirmedRelays.map((o) => {
    const ticket = o.ticket_id ?? "未知票据";
    const gen = o.revoked_generation !== null ? `gen ${o.revoked_generation}` : "待定代次";
    const url = o.relay_url ?? "未知中继地址";
    return `${ticket} (${gen} · ${url})`;
  });
  const needsHomeConfirm = item.reconfirmation_required && item.home === "pending";
  const needsAccountConfirm = item.reconfirmation_required && item.account === "pending";
  const hasPendingRelay = item.relay === "pending";

  let badgeText: string;
  let detailText: string;
  if (item.reconfirmation_required) {
    const sides: string[] = [];
    if (needsHomeConfirm) sides.push("Home 端");
    if (needsAccountConfirm) sides.push("账号目录");
    badgeText = "待按来源显式重确认";
    detailText =
      `旧版无公钥历史记录不会仅凭同名自动跨端执行吊销；请分别核对并确认待处理来源（${sides.join("、")}）` +
      (hasPendingRelay
        ? `；同时存在 ${unconfirmedRelayCount} 条历史盲中继待确认票据。`
        : "。");
  } else if (hasPendingRelay) {
    badgeText = "历史中继待办（后台自动重试）";
    detailText =
      `该历史记录的设备侧已核对结清，但仍有 ${unconfirmedRelayCount} 条历史盲中继票据等待中继确认（不会误标为全部完成）。`;
  } else {
    badgeText = "历史遗留待办处理中";
    detailText = "存在历史遗留未结义务，后台将继续核对。";
  }

  return {
    key: legacyPendingRowKey(item),
    needsHomeConfirm,
    needsAccountConfirm,
    hasPendingRelay,
    unconfirmedRelayCount,
    relayTicketLabels,
    badgeText,
    detailText,
  };
}

export function mergeLegacyPendingRows(
  existing: V2LegacyPendingRevocation[],
  incoming: V2LegacyPendingRevocation[]
): V2LegacyPendingRevocation[] {
  const out = [...existing];
  const seen = new Set(out.map(legacyPendingRowKey));
  for (const item of incoming) {
    const k = legacyPendingRowKey(item);
    if (!seen.has(k)) {
      seen.add(k);
      out.push(item);
    }
  }
  return out;
}

function describeRevocationStep(step: V2RevocationStep): {
  text: string;
  tone: "ok" | "warn" | "danger" | "muted";
} {
  switch (step) {
    case "revoked":
      return { text: "已确认吊销", tone: "ok" };
    case "pending":
      return { text: "待确认（后台自动重试）", tone: "warn" };
    case "not_paired":
      return { text: "未在此 Home 配对", tone: "muted" };
    case "decided_elsewhere":
      return { text: "由远端 Home 裁决", tone: "warn" };
    case "not_used":
      return { text: "未使用中继票据", tone: "muted" };
    case "not_listed":
      return { text: "账号目录无此设备", tone: "muted" };
    case "not_signed_in":
      return { text: "未登录账号", tone: "muted" };
  }
}

const PENDING_PARTY_LABEL: Record<string, string> = {
  home: "Home 权威端",
  relay: "盲中继票据",
  account: "账号目录",
};

/**
 * Formats the 3-party revocation result (`home` / `relay` / `account`) honestly:
 * - `confirmedRevoked` is ONLY true when `home === "revoked"` AND `result.revoked === true`.
 * - Counts unconfirmed relay obligations from `pending_relays` (falling back to legacy `relays`).
 * - Shares `badgeText`, `summaryText`, and `statusBarText` across the receipt card and status bar.
 */
export function formatRevocationBreakdown(result: V2HomeRevokeDeviceResult): RevocationBreakdown {
  const confirmedRevoked = result.revoked === true && result.home === "revoked";
  const unconfirmedRelays = Array.isArray(result.pending_relays)
    ? result.pending_relays.filter(
        (o) =>
          o.revoked_generation === null ||
          o.confirmed_generation === undefined ||
          o.confirmed_generation === null ||
          o.confirmed_generation < o.revoked_generation
      )
    : (result.relays ?? []).filter(
        (r) =>
          result.policy_generation === undefined ||
          result.policy_generation === null ||
          r.confirmed_generation === undefined ||
          r.confirmed_generation === null ||
          r.confirmed_generation < result.policy_generation
      );
  const unconfirmedRelayCount = unconfirmedRelays.length;
  const unknownRelayCount = unconfirmedRelays.filter((r) => r.relay_url === null).length;

  const homeStep = describeRevocationStep(result.home);
  const relayStep = describeRevocationStep(result.relay);
  const accountStep = describeRevocationStep(result.account);

  const relayStatusText =
    result.relay === "pending"
      ? unknownRelayCount > 0
        ? `待确认（${unconfirmedRelayCount} 条未确认，含 ${unknownRelayCount} 条未知地址旧中继）`
        : unconfirmedRelayCount > 0
          ? `待确认（${unconfirmedRelayCount} 条中继票据待确认，后台自动重试）`
          : relayStep.text
      : relayStep.text;

  const rows: RevocationPartyRow[] = [
    {
      key: "home",
      label: "Home 权威端",
      step: result.home,
      statusText: homeStep.text,
      tone: result.home_error ? "danger" : homeStep.tone,
      error: result.home_error ?? null,
    },
    {
      key: "relay",
      label: "盲中继路由票据",
      step: result.relay,
      statusText: relayStatusText,
      tone: result.relay_error ? "danger" : relayStep.tone,
      error: result.relay_error ?? null,
    },
    {
      key: "account",
      label: "账号设备目录",
      step: result.account,
      statusText: accountStep.text,
      tone: result.account_error ? "danger" : accountStep.tone,
      error: result.account_error ?? null,
    },
  ];

  const pendingLabels = result.pending.map((p) => PENDING_PARTY_LABEL[p] ?? p);
  const hasHomePending = result.pending.includes("home");
  const hasAccountPending = result.pending.includes("account");
  const hasRelayPending = result.pending.includes("relay");
  const reconfirmationRequired = result.reconfirmation_required === true;
  const legacyPending = Array.isArray(result.legacy_pending) ? result.legacy_pending : [];
  const hasLegacyPending = legacyPending.length > 0;

  let statusKind: "home_revoked" | "account_only_complete" | "pending";
  let badgeText: string;
  let summaryText: string;
  let statusBarText: string;
  if (reconfirmationRequired) {
    statusKind = "pending";
    badgeText = "历史无公钥待办需按来源重确认 (revoked=false)";
    summaryText =
      "旧版无公钥待办无法证明两端身份一致，不会自动跨端吊销；请按 Home 端或账号目录分别核对重确认。";
    statusBarText = `设备 ${result.device_id} 需按来源显式重确认`;
  } else if (confirmedRevoked && result.complete && !hasLegacyPending) {
    statusKind = "home_revoked";
    badgeText = "Home 已确认吊销 (revoked=true)";
    summaryText = "设备已在 Home 确认吊销，全部相关方已同步完成。";
    statusBarText = `设备 ${result.device_id} 已在 Home 确认吊销`;
  } else if (confirmedRevoked && result.complete && hasLegacyPending) {
    statusKind = "home_revoked";
    badgeText = "Home 已确认吊销 · 仍有历史未结义务";
    summaryText = `本次单端操作已在 Home 确认吊销，但仍有 ${legacyPending.length} 条历史遗留未结义务（例如历史盲中继票据或另一端待重确认），与本次单端结果分开追踪。`;
    statusBarText = `设备 ${result.device_id} 本次 Home 吊销已完成（另有 ${legacyPending.length} 条历史未结义务）`;
  } else if (confirmedRevoked) {
    statusKind = "home_revoked";
    badgeText = "Home 已确认吊销 (revoked=true)";
    summaryText = `设备已在 Home 确认吊销（不可再接入），但仍有待同步项：${pendingLabels.join("、")}（后台自动重试）。`;
    statusBarText = `设备 ${result.device_id} 已在 Home 确认吊销（待同步：${pendingLabels.join("、")}）`;
  } else if (result.complete && result.home === "not_paired" && result.account === "revoked") {
    statusKind = hasLegacyPending ? "pending" : "account_only_complete";
    badgeText = hasLegacyPending
      ? "仅账号目录已完成 · 仍有历史未结义务 (revoked=false)"
      : "仅账号目录已吊销（本机 Home 未配对，revoked=false）";
    summaryText = hasLegacyPending
      ? `本次单端账号目录吊销已完成（未按同名合并 Home 身份），但存在 ${legacyPending.length} 条历史遗留未结义务（例如待确认的历史盲中继票据或另一端待重确认），请在下方历史待办中查看。`
      : "已完成账号目录吊销；该设备未在本机 Home 配对，因此未产生 Home 权威吊销裁决（revoked = false）。";
    statusBarText = hasLegacyPending
      ? `设备 ${result.device_id} 本次账号目录吊销已完成（另有 ${legacyPending.length} 条历史未结义务）`
      : `设备 ${result.device_id} 已完成账号目录吊销（本机 Home 未配对）`;
  } else if (result.complete && result.home === "decided_elsewhere") {
    statusKind = hasLegacyPending ? "pending" : "account_only_complete";
    badgeText = hasLegacyPending
      ? "本端已同步 · 仍有历史未结义务 (revoked=false)"
      : "本端已同步（由远端 Home 裁决，revoked=false）";
    summaryText = hasLegacyPending
      ? `本端单端步骤已完成，但存在 ${legacyPending.length} 条历史遗留未结义务待处理。`
      : "当前为远端受控节点，需由所属 Home 权威端确认吊销（revoked = false）。";
    statusBarText = hasLegacyPending
      ? `设备 ${result.device_id} 本端已同步（另有 ${legacyPending.length} 条历史未结义务）`
      : `设备 ${result.device_id} 本端已同步（由远端 Home 裁决）`;
  } else if (!hasHomePending && hasAccountPending && !hasRelayPending) {
    statusKind = "pending";
    badgeText = "等待账号目录同步 (revoked=false)";
    summaryText =
      result.home === "not_paired"
        ? "该设备未在本机 Home 配对，当前等待账号目录同步吊销（后台自动重试，revoked = false）。"
        : "当前等待账号目录同步吊销（后台自动重试，revoked = false）。";
    statusBarText = `设备 ${result.device_id} 吊销请求已记录，等待账号目录同步`;
  } else if (!hasHomePending && hasRelayPending) {
    statusKind = "pending";
    badgeText = hasAccountPending
      ? "等待盲中继与账号目录同步 (revoked=false)"
      : "等待盲中继票据确认 (revoked=false)";
    summaryText = `仍有待同步项：${pendingLabels.join("、")}（后台自动重试，revoked = false）。`;
    statusBarText = `设备 ${result.device_id} 吊销请求已记录，等待${pendingLabels.join("与")}同步`;
  } else {
    statusKind = "pending";
    badgeText = "待 Home 确认吊销 (revoked=false)";
    summaryText =
      "Home 尚未确认吊销，因此设备目前仍视为未完成吊销（revoked = false，后台自动重试）。";
    statusBarText = `设备 ${result.device_id} 吊销请求已记录，等待 Home 确认`;
  }

  return {
    confirmedRevoked,
    complete: result.complete,
    reconfirmationRequired,
    hasLegacyPending,
    legacyPending,
    statusKind,
    badgeText,
    summaryText,
    statusBarText,
    unconfirmedRelayCount,
    unknownRelayCount,
    rows,
  };
}

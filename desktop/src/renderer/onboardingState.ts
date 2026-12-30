import type {
  M1Overview,
  M3FleetStatus,
  PingInfo,
  V2DeviceDirectoryEntry,
  V2HomeConfigureRelayInput,
  V2HomeMode,
  V2HomeModeChoice,
  V2HomePairingPayload,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
  V2Project,
  V2RemoteHomeTarget,
  V2RevocationStep,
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
 */
export function deriveAccountScopeKey(onboarding: V2OnboardingStatus | null): string {
  if (!onboarding) return "unknown";
  const acc = onboarding.account;
  if (!acc) return `${onboarding.auth_mode}|none`;
  return [
    onboarding.auth_mode,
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

/** Computes a route fingerprint for invalidating generated pairing payloads on network/relay changes. */
export function derivePairingRouteKey(homeStatus: V2HomeStatus | null): string {
  if (!homeStatus) return "none";
  return [
    homeStatus.home_mode ?? "null",
    homeStatus.lan_access ? "lan1" : "lan0",
    homeStatus.home.running ? "run1" : "run0",
    homeStatus.home.sync_addr ?? "",
    homeStatus.home.pairing_addr ?? "",
    homeStatus.relay?.url ?? "",
    homeStatus.relay?.enabled ? "rel1" : "rel0",
    homeStatus.relay?.home_route_id ?? "",
  ].join("|");
}

export function isPairingPayloadUsable(
  payload: V2HomePairingPayload | null,
  generatedRouteKey: string,
  currentRouteKey: string,
  nowMs = Date.now()
): { usable: boolean; reason: "none" | "expired" | "route_changed"; remainingSecs: number } {
  if (!payload) return { usable: false, reason: "none", remainingSecs: 0 };
  if (generatedRouteKey !== currentRouteKey) {
    return { usable: false, reason: "route_changed", remainingSecs: 0 };
  }
  const remainingMs = payload.expires_at_ms - nowMs;
  if (remainingMs <= 0) {
    return { usable: false, reason: "expired", remainingSecs: 0 };
  }
  return {
    usable: true,
    reason: "none",
    remainingSecs: Math.ceil(remainingMs / 1000),
  };
}

export type LocalRelayIntent = "unchanged" | "remove" | "disable" | "enable";

export interface LocalHomeSavePlan {
  /** Whether to run `v2.home.configure_relay` BEFORE `v2.onboarding.set_home_mode` so old relays are never dialed. */
  configureBeforeSetMode: boolean;
  relayInput: V2HomeConfigureRelayInput | null;
  /** Rollback input if `configure_relay` succeeded before `set_home_mode` failed. */
  rollbackRelayInput: V2HomeConfigureRelayInput | null;
  setModeInput: { home_mode: "local_embedded_home"; lan_access: boolean };
}

/**
 * Plans Step 2 local Home + blind relay persistence so that:
 * - Clearing or disabling a relay is applied BEFORE `set_home_mode` starts Home (0 dials to old relay).
 * - Unmodified/disabled relays are NEVER silently re-enabled (`enabled: true`).
 * - A new/edited relay URL is validated & applied before `set_home_mode` activates Home, with clean rollback
 *   if `set_home_mode` fails.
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
  const canConfigureBefore = canManageLocalHomeControls(currentHomeStatus);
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
      // Explicit enable with cleared URL falls back to removing relay cleanly rather than reviving old URL.
      relayInput = { relay_url: null };
    }
  }

  let rollbackRelayInput: V2HomeConfigureRelayInput | null = null;
  if (relayInput && canConfigureBefore) {
    if (currentRelay) {
      rollbackRelayInput = {
        relay_url: currentRelay.url,
        allow_insecure_loopback: currentRelay.allow_insecure_loopback,
        enabled: currentRelay.enabled,
        start_home: currentHomeStatus?.autostart ?? false,
      };
    } else {
      rollbackRelayInput = { relay_url: null };
    }
  }

  return {
    configureBeforeSetMode: Boolean(relayInput && canConfigureBefore),
    relayInput,
    rollbackRelayInput,
    setModeInput: {
      home_mode: "local_embedded_home",
      lan_access: lanAccess,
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

/**
 * Distinguishes Home-confirmed device revocation from account-directory-only revocation.
 * Per backend invariant, ONLY Home decides whether a device may still access this Home.
 */
export function classifyDeviceRevocationBadge(
  device: V2DeviceDirectoryEntry,
  sources: string[],
  latestReport: V2HomeRevokeDeviceResult | null
): "home_revoked" | "account_only_revoked" | "active" {
  if (
    latestReport &&
    latestReport.device_id === device.device_id &&
    latestReport.revoked === true &&
    latestReport.home === "revoked"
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
  summaryText: string;
  unknownRelayCount: number;
  rows: RevocationPartyRow[];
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

/**
 * Formats the 3-party revocation result (`home` / `relay` / `account`) honestly:
 * `confirmedRevoked` is ONLY true when `home === "revoked"` AND `result.revoked === true`.
 */
export function formatRevocationBreakdown(result: V2HomeRevokeDeviceResult): RevocationBreakdown {
  const confirmedRevoked = result.revoked === true && result.home === "revoked";
  const unknownRelayCount = (result.relays ?? []).filter((r) => r.relay_url === null).length;

  const homeStep = describeRevocationStep(result.home);
  const relayStep = describeRevocationStep(result.relay);
  const accountStep = describeRevocationStep(result.account);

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
      statusText:
        unknownRelayCount > 0 && result.relay === "pending"
          ? `待确认（含 ${unknownRelayCount} 条未知地址旧中继）`
          : relayStep.text,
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

  let summaryText: string;
  if (confirmedRevoked && result.complete) {
    summaryText = "设备已在 Home 确认吊销，全部相关方已同步完成。";
  } else if (confirmedRevoked) {
    summaryText = `设备已在 Home 确认吊销（不可再接入），但仍有待同步项：${result.pending.join("、")}（后台自动重试）。`;
  } else {
    summaryText = "Home 尚未确认吊销，因此设备目前仍视为未完成吊销（revoked = false）。";
  }

  return {
    confirmedRevoked,
    complete: result.complete,
    summaryText,
    unknownRelayCount,
    rows,
  };
}

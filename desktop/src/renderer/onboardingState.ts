import type {
  M3FleetStatus,
  PingInfo,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
  V2Project,
  V2RemoteHomeTarget,
  V2RevocationStep,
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
 * Only auto-shows the full-screen Landing overlay on genuine first use:
 * not paired-remote, onboarding has not been completed yet, AND the user has zero projects.
 * Existing users and workbench E2E flows with a seeded project go straight to the workbench,
 * while still able to open Landing anytime from Settings or the Sidebar status capsule.
 */
export function shouldAutoShowLanding(
  onboarding: V2OnboardingStatus | null,
  projects: V2Project[],
  pairedRemote: boolean
): boolean {
  if (pairedRemote || !onboarding) return false;
  return !onboarding.completed && projects.length === 0;
}

/** Matches `wovra_net::security_code(home_cert_fp)`: first 20 uppercase hex chars grouped by 4. */
export function formatSecurityCode(homeCertFp: string | null | undefined): string {
  if (!homeCertFp) return "";
  const clean = homeCertFp.trim().toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(clean)) return "";
  const head = clean.slice(0, 20);
  return head.match(/.{1,4}/g)?.join("-") ?? "";
}

/** Computes the Sidebar bottom Home & Blind Relay status pill state. */
export function deriveSidebarHomePill(params: {
  homeStatus: V2HomeStatus | null;
  onboarding: V2OnboardingStatus | null;
  fleet: M3FleetStatus | null;
  ping: PingInfo | null;
  connected: boolean;
  connectionError: string | null;
}): SidebarHomePill {
  const { homeStatus, onboarding, fleet, ping, connected, connectionError } = params;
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

  if (homeStatus) {
    const activation = homeStatus.home_activation.state;
    const remoteLink = homeStatus.remote?.link.state ?? null;

    if (activation === "revoked" || remoteLink === "revoked") {
      return {
        tone: "danger",
        label: "远程 Home · 设备已吊销",
        detail: "该设备已被远端 Home 撤销访问权限，需重新配对",
        showAlertBadge: true,
      };
    }

    if (homeStatus.home_mode === "remote_self_hosted_home") {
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
          detail: "需以 paired-remote 角色重启后连接远端 Home",
          showAlertBadge: true,
        };
      }
      if (activation === "needs_pairing") {
        return {
          tone: "warn",
          label: "远程 Home · 待配对",
          detail: "请先完成 6 位安全码配对",
          showAlertBadge: true,
        };
      }
      if (homeStatus.connection_state === "relay_error") {
        return {
          tone: "danger",
          label: "远程 Home · 连接异常",
          detail: homeStatus.error ?? "无法连接远端 Home",
          showAlertBadge: true,
        };
      }
      return {
        tone: "warn",
        label: "远程 Home · 未配置中继",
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
        detail: homeStatus.error ?? "盲中继连接失败",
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

  return {
    tone: "ok",
    label:
      ping?.daemonRoleMode === "paired-remote"
        ? "远端 Home 副本"
        : onlineRunners > 0
          ? `本机 Home · ${onlineRunners} 节点在线`
          : "本机 Home · 在线",
    detail: "点击管理 Home、盲中继与设备配对",
    showAlertBadge: false,
  };
}

export interface ParsedPairingOfferDraft {
  target: Partial<V2RemoteHomeTarget>;
  securityCode: string;
  accountId: string | null;
  inviteId: string | null;
}

/**
 * Parses a pasted `PairingOffer` JSON (from `v2.home.pairing_payload`) or bare `QrPayloadV2` JSON
 * into editable `RemoteHomeTarget` fields without ever fabricating missing fields.
 */
export function parsePairingOfferPayload(
  raw: string
): { ok: true; data: ParsedPairingOfferDraft } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, error: "请粘贴配对载荷 JSON" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, error: "配对载荷不是合法 JSON，请完整复制后再粘贴" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "配对载荷结构无效" };
  }
  const obj = parsed as Record<string, unknown>;
  const qr = (obj.qr && typeof obj.qr === "object" ? obj.qr : obj) as Record<string, unknown>;
  const home = (obj.home && typeof obj.home === "object" ? obj.home : null) as
    | Record<string, unknown>
    | null;
  const endpoints = (qr.endpoints && typeof qr.endpoints === "object" ? qr.endpoints : null) as
    | Record<string, unknown>
    | null;
  const relayObj = (endpoints?.relay && typeof endpoints.relay === "object"
    ? endpoints.relay
    : null) as Record<string, unknown> | null;

  const fpRaw = typeof qr.home_cert_fp === "string" ? qr.home_cert_fp.trim().toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(fpRaw)) {
    return { ok: false, error: "配对载荷缺少合法的 64 位 SHA-256 证书指纹 (home_cert_fp)" };
  }

  const deviceId =
    (home && typeof home.device_id === "string" && home.device_id.trim()) ||
    (typeof qr.home_id === "string" && qr.home_id.trim()) ||
    "";
  const displayName =
    home && typeof home.display_name === "string" && home.display_name.trim()
      ? home.display_name.trim()
      : undefined;
  const lanFromEndpoints =
    endpoints && typeof endpoints.lan_sync_addr === "string" && endpoints.lan_sync_addr.trim()
      ? endpoints.lan_sync_addr.trim()
      : undefined;
  const lanFromHome =
    home && Array.isArray(home.lan_addrs) && typeof home.lan_addrs[0] === "string"
      ? home.lan_addrs[0].trim()
      : undefined;
  const lanFromQr =
    typeof qr.sync_addr === "string" && qr.sync_addr.trim() ? qr.sync_addr.trim() : undefined;
  const relayUrl =
    (relayObj && typeof relayObj.relay_url === "string" && relayObj.relay_url.trim()) ||
    (typeof qr.relay_url === "string" && qr.relay_url.trim()) ||
    undefined;

  const target: Partial<V2RemoteHomeTarget> = {
    home_cert_fp: fpRaw,
    ...(deviceId ? { device_id: deviceId } : {}),
    ...(displayName ? { display_name: displayName } : {}),
    ...(lanFromEndpoints || lanFromHome || lanFromQr
      ? { lan_addr: lanFromEndpoints || lanFromHome || lanFromQr }
      : {}),
    ...(relayUrl ? { relay_url: relayUrl } : {}),
  };

  return {
    ok: true,
    data: {
      target,
      securityCode: formatSecurityCode(fpRaw),
      accountId: typeof obj.account_id === "string" ? obj.account_id : null,
      inviteId: typeof qr.invite_id === "string" ? qr.invite_id : null,
    },
  };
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
    return `当前未配置远端账号服务，可直接点击「跳过登录，仅本地离线使用」 (${raw})`;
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

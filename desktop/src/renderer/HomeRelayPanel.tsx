import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  V2HomeDevicesPage,
  V2HomePairingPayload,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2LegacyPendingRevocation,
  V2OnboardingStatus,
  V2RevokeTargetSource,
} from "../shared/types";
import { useIme } from "./ime";
import {
  buildDirectoryRows,
  canManageLocalHomeControls,
  checkDevicesPageEpoch,
  classifyDeviceRevocationBadge,
  deriveAccountScopeKey,
  describeLegacyPendingItem,
  describeOnboardingError,
  type DirectoryDeviceRow,
  formatRevocationBreakdown,
  isPairingPayloadUsable,
  mergeLegacyPendingRows,
  shouldUpdateRevocationReport,
} from "./onboardingState";
import { encodeQr } from "./qr";

export interface HomeRelayPanelProps {
  modalSessionId?: number;
  homeStatus: V2HomeStatus | null;
  onboarding: V2OnboardingStatus | null;
  /** Live `home.devices_changed` push signal from `App.tsx` so background revocation retries update UI. */
  lastDeviceEvent?: { seq: number; report: V2HomeRevokeDeviceResult | null };
  onHomeStatusChange?: (next: V2HomeStatus) => void;
  onOnboardingChange?: (next: V2OnboardingStatus) => void;
  onRefreshHome?: () => Promise<V2HomeStatus | null>;
  onRefreshOnboardingAndHome?: () => Promise<void>;
  onOpenLanding?: (expectedSessionId?: number) => void;
  onStatus: (text: string) => void;
}

const CONNECTION_META: Record<
  string,
  { label: string; chipClass: string }
> = {
  relay_connected: { label: "盲中继已连接", chipClass: "host-ok" },
  lan_ready: { label: "局域网就绪", chipClass: "host-ok" },
  relay_unconfigured: { label: "未配置盲中继", chipClass: "host-pending" },
  relay_error: { label: "中继连接异常", chipClass: "host-error" },
};

const SOURCE_BADGES: Record<string, string> = {
  this_device: "本机",
  home: "Home 已配对",
  account: "账号目录",
};

interface PendingRevokeConfirm {
  deviceId: string;
  scopeKey: string;
  loginEpoch: string | null | undefined;
  deviceKey: string | null;
  targetSource: V2RevokeTargetSource;
  fromLegacy?: boolean;
}

export function HomeRelayPanel({
  modalSessionId,
  homeStatus,
  onboarding,
  lastDeviceEvent,
  onHomeStatusChange,
  onOnboardingChange,
  onRefreshHome,
  onRefreshOnboardingAndHome,
  onOpenLanding,
  onStatus,
}: HomeRelayPanelProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Relay editor state (protected by dirty flag against background refresh clobbering)
  const [relayUrl, setRelayUrl] = useState(homeStatus?.relay?.url ?? "");
  const [relayEnabled, setRelayEnabled] = useState(homeStatus?.relay?.enabled ?? true);
  const [relayStartHome, setRelayStartHome] = useState(homeStatus?.autostart ?? true);
  const [relayLoopback, setRelayLoopback] = useState(
    homeStatus?.relay?.allow_insecure_loopback ?? false
  );
  const [relayCaPem, setRelayCaPem] = useState("");
  const [showCaInput, setShowCaInput] = useState(false);
  const relayDirtyRef = useRef(false);

  // Pairing payload with endpoint/cert binding & 120s live countdown
  const [pairingPayload, setPairingPayload] = useState<V2HomePairingPayload | null>(null);
  const [pairingInvalidReason, setPairingInvalidReason] = useState<"expired" | "route_changed" | null>(
    null
  );
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [copiedPayload, setCopiedPayload] = useState(false);

  // Paginated devices & 3-party revocation (strictly bound to server `login_epoch` & `accountScopeKey`)
  const accountScopeKey = useMemo(() => deriveAccountScopeKey(onboarding), [onboarding]);
  const onboardingLoaded = onboarding !== null;
  const currentLoginEpoch: string | null = onboarding
    ? (onboarding.login_epoch ?? onboarding.account?.login_epoch ?? null)
    : null;
  const [directoryLoginEpoch, setDirectoryLoginEpoch] = useState<string | null | undefined>(undefined);
  const [directoryRows, setDirectoryRows] = useState<DirectoryDeviceRow[]>([]);
  const [thisDeviceId, setThisDeviceId] = useState("");
  const [totalDevices, setTotalDevices] = useState(0);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [legacyPendingRows, setLegacyPendingRows] = useState<V2LegacyPendingRevocation[]>([]);
  const [legacyTotal, setLegacyTotal] = useState(0);
  const [legacyNextOffset, setLegacyNextOffset] = useState<number | null>(null);
  const [loadingLegacyMore, setLoadingLegacyMore] = useState(false);
  const [devicesAccountErr, setDevicesAccountErr] = useState<string | null>(null);
  const [directoryStale, setDirectoryStale] = useState(false);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState<PendingRevokeConfirm | null>(null);
  const [revocationReport, setRevocationReport] = useState<V2HomeRevokeDeviceResult | null>(null);

  // Onboarding reset confirm
  const [confirmReset, setConfirmReset] = useState(false);

  const ime = useIme();
  const mountedRef = useRef(true);
  const devicesGenRef = useRef(0);
  // Ignore cached `lastDeviceEvent` emitted BEFORE this panel mounted so reopening Settings never replays old reports!
  const mountedEventSeqRef = useRef(lastDeviceEvent?.seq ?? 0);
  const onboardingRef = useRef(onboarding);
  onboardingRef.current = onboarding;
  const directoryRowsRef = useRef(directoryRows);
  directoryRowsRef.current = directoryRows;
  const legacyPendingRowsRef = useRef(legacyPendingRows);
  legacyPendingRowsRef.current = legacyPendingRows;
  const legacyGenRef = useRef(0);
  const directoryLoginEpochRef = useRef<string | null | undefined>(directoryLoginEpoch);
  directoryLoginEpochRef.current = directoryLoginEpoch;
  const scopeKeyRef = useRef(accountScopeKey);
  scopeKeyRef.current = accountScopeKey;
  const loginEpochRef = useRef<string | null>(currentLoginEpoch);
  loginEpochRef.current = currentLoginEpoch;
  const onRefreshHomeRef = useRef(onRefreshHome);
  onRefreshHomeRef.current = onRefreshHome;
  const onRefreshOnboardingAndHomeRef = useRef(onRefreshOnboardingAndHome);
  onRefreshOnboardingAndHomeRef.current = onRefreshOnboardingAndHome;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      devicesGenRef.current += 1;
      legacyGenRef.current += 1;
    };
  }, []);

  useEffect(() => {
    if (!homeStatus || relayDirtyRef.current) return;
    setRelayUrl(homeStatus.relay?.url ?? "");
    setRelayEnabled(homeStatus.relay?.enabled ?? true);
    setRelayLoopback(homeStatus.relay?.allow_insecure_loopback ?? false);
    setRelayStartHome(homeStatus.autostart);
  }, [homeStatus]);

  // 1s ticker while an active pairing payload is displayed
  useEffect(() => {
    if (!pairingPayload) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [pairingPayload]);

  const payloadState = useMemo(
    () => isPairingPayloadUsable(pairingPayload, homeStatus, nowMs),
    [pairingPayload, homeStatus, nowMs]
  );

  // Immediately clear stale pairing payload when expired or when LAN/relay routes change
  useEffect(() => {
    if (!pairingPayload) return;
    if (!payloadState.usable && (payloadState.reason === "expired" || payloadState.reason === "route_changed")) {
      setPairingPayload(null);
      setCopiedPayload(false);
      setPairingInvalidReason(payloadState.reason);
    }
  }, [pairingPayload, payloadState]);

  // Unified epoch-checked refresh so late reads NEVER overwrite newer writes!
  const refreshHome = useCallback(async () => {
    try {
      if (onRefreshHomeRef.current) {
        await onRefreshHomeRef.current();
      } else {
        await window.wovra.v2HomeStatus();
      }
    } catch (err) {
      if (!mountedRef.current) return;
      setError(describeOnboardingError(err));
    }
  }, []);

  const loadDevicesPage = useCallback(async (offset: number, append: boolean) => {
    if (!onboardingRef.current) {
      // Wait until authoritative onboarding login_epoch is loaded (never confuse unloaded with signed-out null!)
      return;
    }
    const gen = ++devicesGenRef.current;
    const expectedScope = scopeKeyRef.current;
    setLoadingDevices(true);
    try {
      const page: V2HomeDevicesPage = await window.wovra.v2HomeDevices({ offset });
      if (!mountedRef.current || gen !== devicesGenRef.current || expectedScope !== scopeKeyRef.current) {
        return;
      }
      const epochCheck = checkDevicesPageEpoch({
        onboarding: onboardingRef.current,
        pageLoginEpoch: page.login_epoch,
        previousDirectoryEpoch: directoryLoginEpochRef.current,
        append,
      });
      if (
        !epochCheck.ok ||
        (page.account_error && page.account_error.includes("ERR_ACCOUNT_CHANGED"))
      ) {
        // Login epoch mismatch on ANY page (page 0, refresh, or append) -> wipe directory/confirm/report & resync onboarding!
        setDirectoryRows([]);
        setTotalDevices(0);
        setNextOffset(null);
        setLegacyPendingRows([]);
        setLegacyTotal(0);
        setLegacyNextOffset(null);
        setConfirmRevoke(null);
        setRevocationReport(null);
        setDirectoryLoginEpoch(undefined);
        setDirectoryStale(true);
        setDevicesAccountErr(page.account_error ?? "ERR_ACCOUNT_CHANGED");
        void onRefreshOnboardingAndHomeRef.current?.();
        return;
      }
      setDirectoryStale(false);
      setDirectoryLoginEpoch(epochCheck.epoch);
      const pageRows = buildDirectoryRows(page);
      const nextRows = append
        ? (() => {
            const out = [...directoryRowsRef.current];
            const seen = new Set(out.map((r) => r.rowKey));
            for (const row of pageRows) {
              if (!seen.has(row.rowKey)) {
                seen.add(row.rowKey);
                out.push(row);
              }
            }
            return out;
          })()
        : pageRows;
      setDirectoryRows(nextRows);
      const nextLegacyRows = append
        ? legacyPendingRowsRef.current
        : Array.isArray(page.reconfirmation_pending)
          ? page.reconfirmation_pending
          : [];
      if (!append) {
        setLegacyPendingRows(nextLegacyRows);
        setLegacyTotal(page.reconfirmation_total ?? nextLegacyRows.length);
        setLegacyNextOffset(page.reconfirmation_next_offset ?? null);
      }
      // Cancel any pending confirmation whose device disappeared, changed pubkey, OR changed source!
      setConfirmRevoke((prev) => {
        if (!prev) return null;
        if (prev.scopeKey !== expectedScope || prev.loginEpoch !== epochCheck.epoch) return null;
        if (prev.fromLegacy) {
          const legacyMatch = nextLegacyRows.some(
            (item) =>
              item.device_id === prev.deviceId &&
              item.reconfirmation_required &&
              ((prev.targetSource === "home" && item.home === "pending") ||
                (prev.targetSource === "account" && item.account === "pending"))
          );
          return legacyMatch ? prev : null;
        }
        const stillMatches = nextRows.some(
          (r) =>
            r.device.device_id === prev.deviceId &&
            (r.device.ed25519_pubkey ?? null) === prev.deviceKey &&
            r.targetSource === prev.targetSource
        );
        return stillMatches ? prev : null;
      });
      setThisDeviceId(page.this_device_id);
      setTotalDevices(page.total);
      setNextOffset(page.next_offset);
      setDevicesAccountErr(page.account_error);
    } catch (err) {
      if (!mountedRef.current || gen !== devicesGenRef.current) return;
      const msg = describeOnboardingError(err);
      if (msg.includes("ERR_ACCOUNT_CHANGED")) {
        setDirectoryRows([]);
        setTotalDevices(0);
        setNextOffset(null);
        setLegacyPendingRows([]);
        setLegacyTotal(0);
        setLegacyNextOffset(null);
        setConfirmRevoke(null);
        setRevocationReport(null);
        setDirectoryLoginEpoch(undefined);
        setDirectoryStale(true);
        void onRefreshOnboardingAndHomeRef.current?.();
      }
      setError(msg);
    } finally {
      if (mountedRef.current && gen === devicesGenRef.current) {
        setLoadingDevices(false);
      }
    }
  }, []);

  const loadMoreLegacyPending = useCallback(async (reconfirmationOffset: number) => {
    if (!onboardingRef.current) return;
    const gen = ++legacyGenRef.current;
    const expectedScope = scopeKeyRef.current;
    setLoadingLegacyMore(true);
    try {
      const page: V2HomeDevicesPage = await window.wovra.v2HomeDevices({
        offset: 0,
        reconfirmation_offset: reconfirmationOffset,
      });
      if (!mountedRef.current || gen !== legacyGenRef.current || expectedScope !== scopeKeyRef.current) {
        return;
      }
      const epochCheck = checkDevicesPageEpoch({
        onboarding: onboardingRef.current,
        pageLoginEpoch: page.login_epoch,
        previousDirectoryEpoch: directoryLoginEpochRef.current,
        append: true,
      });
      if (
        !epochCheck.ok ||
        (page.account_error && page.account_error.includes("ERR_ACCOUNT_CHANGED"))
      ) {
        setDirectoryRows([]);
        setTotalDevices(0);
        setNextOffset(null);
        setLegacyPendingRows([]);
        setLegacyTotal(0);
        setLegacyNextOffset(null);
        setConfirmRevoke(null);
        setRevocationReport(null);
        setDirectoryLoginEpoch(undefined);
        setDirectoryStale(true);
        setDevicesAccountErr(page.account_error ?? "ERR_ACCOUNT_CHANGED");
        void onRefreshOnboardingAndHomeRef.current?.();
        return;
      }
      const incoming = Array.isArray(page.reconfirmation_pending) ? page.reconfirmation_pending : [];
      setLegacyPendingRows((prev) => mergeLegacyPendingRows(prev, incoming));
      setLegacyTotal(page.reconfirmation_total ?? legacyPendingRowsRef.current.length + incoming.length);
      setLegacyNextOffset(page.reconfirmation_next_offset ?? null);
    } catch (err) {
      if (!mountedRef.current || gen !== legacyGenRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current && gen === legacyGenRef.current) {
        setLoadingLegacyMore(false);
      }
    }
  }, []);

  // Reset and reload device directory whenever the signed-in account / login epoch changes
  useEffect(() => {
    devicesGenRef.current += 1;
    legacyGenRef.current += 1;
    setDirectoryRows([]);
    setTotalDevices(0);
    setNextOffset(null);
    setLegacyPendingRows([]);
    setLegacyTotal(0);
    setLegacyNextOffset(null);
    setConfirmRevoke(null);
    setRevocationReport(null);
    setDirectoryLoginEpoch(undefined);
    setDirectoryStale(false);
    setDevicesAccountErr(null);
    void refreshHome();
    if (onboardingLoaded) {
      void loadDevicesPage(0, false);
    } else {
      void onRefreshOnboardingAndHomeRef.current?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accountScopeKey, onboardingLoaded, refreshHome]);

  // Consume ONLY NEW `home.devices_changed` push events matching `(login_epoch, device_id, ed25519_pubkey)`
  useEffect(() => {
    if (!lastDeviceEvent || lastDeviceEvent.seq <= mountedEventSeqRef.current) return;
    mountedEventSeqRef.current = lastDeviceEvent.seq;
    if (!onboardingRef.current) return;
    const report = lastDeviceEvent.report;
    if (report && typeof report.device_id === "string") {
      setRevocationReport((prev) =>
        shouldUpdateRevocationReport(prev, report, loginEpochRef.current) ? report : prev
      );
    }
    void loadDevicesPage(0, false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastDeviceEvent]);

  const handleConfigureRelay = async (mode: "save" | "disable" | "remove") => {
    setBusy(true);
    setError(null);
    try {
      let next: V2HomeStatus;
      if (mode === "remove") {
        next = await window.wovra.v2HomeConfigureRelay({ relay_url: null });
        if (!mountedRef.current) return;
        relayDirtyRef.current = false;
        setRelayUrl("");
        setRelayCaPem("");
        onStatus("已移除盲中继配置");
      } else if (mode === "disable") {
        next = await window.wovra.v2HomeConfigureRelay({ enabled: false });
        if (!mountedRef.current) return;
        relayDirtyRef.current = false;
        onStatus("已停用盲中继（配置保留）");
      } else {
        const trimmedUrl = relayUrl.trim();
        next = await window.wovra.v2HomeConfigureRelay({
          ...(trimmedUrl ? { relay_url: trimmedUrl } : {}),
          ...(relayCaPem.trim() ? { relay_ca_pem: relayCaPem.trim() } : {}),
          allow_insecure_loopback: relayLoopback,
          enabled: relayEnabled,
          start_home: relayStartHome,
        });
        if (!mountedRef.current) return;
        relayDirtyRef.current = false;
        onStatus("盲中继配置已保存");
      }
      onHomeStatusChange?.(next);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleGeneratePayload = async () => {
    setBusy(true);
    setError(null);
    try {
      const payload = await window.wovra.v2HomePairingPayload({
        ttl_secs: 120,
        start_home: true,
      });
      // Refresh live status through unified epoch-checked reader; `isPairingPayloadUsable` checks
      // the payload's actual issued endpoints (so LAN-only fallback invites stay valid when relay is down).
      await refreshHome();
      if (!mountedRef.current) return;
      setPairingPayload(payload);
      setPairingInvalidReason(null);
      setNowMs(Date.now());
      setCopiedPayload(false);
      onStatus(`已生成配对载荷（证书核验码 ${payload.security_code}，120 秒有效）`);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleCopyPayload = () => {
    if (!pairingPayload) return;
    // Re-check exact Date.now() and issued endpoints against live homeStatus at the instant of copying!
    const liveCheck = isPairingPayloadUsable(pairingPayload, homeStatus, Date.now());
    if (!liveCheck.usable) {
      setPairingPayload(null);
      setCopiedPayload(false);
      setPairingInvalidReason(liveCheck.reason === "none" ? "expired" : liveCheck.reason);
      onStatus("配对载荷已过期或路由已变更，已取消复制，请重新生成");
      return;
    }
    const text = pairingPayload.payload;
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text).then(
        () => {
          if (!mountedRef.current) return;
          setCopiedPayload(true);
          window.setTimeout(() => {
            if (mountedRef.current) setCopiedPayload(false);
          }, 1800);
        },
        () => onStatus("剪贴板不可用，请手动选中复制配对载荷")
      );
    }
  };

  const handleRevokeDevice = async (confirm: PendingRevokeConfirm) => {
    if (
      !onboardingRef.current ||
      confirm.scopeKey !== scopeKeyRef.current ||
      confirm.loginEpoch !== loginEpochRef.current ||
      directoryStale
    ) {
      setConfirmRevoke(null);
      setError("账号状态已变更，旧设备确认已自动取消，请重新核对最新设备列表。");
      void onRefreshOnboardingAndHomeRef.current?.();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      // Server atomically checks `expected_login_epoch`, explicit `expected_device_key` (including `null`),
      // AND `target_source` (`home` / `account` / `both`) so keyless confirmations never expand across sides!
      const res = await window.wovra.v2HomeRevokeDevice(confirm.deviceId, {
        ...(confirm.loginEpoch !== undefined ? { expected_login_epoch: confirm.loginEpoch } : {}),
        expected_device_key: confirm.deviceKey,
        target_source: confirm.targetSource,
      });
      if (!mountedRef.current || confirm.scopeKey !== scopeKeyRef.current) return;
      setRevocationReport(res);
      setConfirmRevoke(null);
      await loadDevicesPage(0, false);
      onStatus(formatRevocationBreakdown(res).statusBarText);
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = describeOnboardingError(err);
      if (msg.includes("ERR_ACCOUNT_CHANGED")) {
        setConfirmRevoke(null);
        setDirectoryStale(true);
        setDirectoryRows([]);
        setRevocationReport(null);
        void onRefreshOnboardingAndHomeRef.current?.();
        void loadDevicesPage(0, false);
      }
      setError(msg);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleResetOnboarding = async () => {
    setBusy(true);
    setError(null);
    let succeeded = false;
    try {
      const next = await window.wovra.v2OnboardingReset();
      if (!mountedRef.current) return;
      succeeded = true;
      onOnboardingChange?.(next);
      setConfirmReset(false);
      await refreshHome();
      if (!mountedRef.current) return;
      onStatus("已重置引导与登录状态");
      // Guarded by original `modalSessionId`: if Settings was closed/replaced while awaiting, does NOT reopen Landing!
      onOpenLanding?.(modalSessionId);
    } catch (err) {
      if (!mountedRef.current) return;
      // Even when secret-store cleanup fails, DB state may already be reset -> always re-read via epoch-checked reader!
      setError(describeOnboardingError(err));
      await onRefreshOnboardingAndHomeRef.current?.();
    } finally {
      if (mountedRef.current) {
        if (!succeeded) setConfirmReset(false);
        setBusy(false);
      }
    }
  };

  const qrEncodeResult = useMemo(() => {
    if (!pairingPayload?.qr_payload || !payloadState.usable) {
      return { svg: null, error: null };
    }
    try {
      return { svg: encodeQr(pairingPayload.qr_payload), error: null };
    } catch (err) {
      return {
        svg: null,
        error: `二维码编码失败（${err instanceof Error ? err.message : "载荷过长或格式异常"}），请复制下方 JSON 文本完成配对`,
      };
    }
  }, [pairingPayload?.qr_payload, payloadState.usable]);

  const breakdown = useMemo(
    () => (revocationReport ? formatRevocationBreakdown(revocationReport) : null),
    [revocationReport]
  );

  const conn = CONNECTION_META[homeStatus?.connection_state ?? "relay_unconfigured"] ?? {
    label: homeStatus?.connection_state ?? "未知",
    chipClass: "host-pending",
  };
  const canManageLocal = canManageLocalHomeControls(homeStatus);

  return (
    <div className="home-relay-panel" data-panel="home-relay">
      <div className="home-relay-header">
        <div>
          <strong>Home 与零信任盲中继</strong>
          <div className="v2-muted-note">
            中继仅盲转发端到端 TLS 密文，不持有密钥且不可读取对话与代码（零知识盲转发）。
          </div>
        </div>
        <div className="home-relay-head-actions">
          <span
            className={`host-chip ${conn.chipClass}`}
            data-home-connection={homeStatus?.connection_state ?? "unknown"}
          >
            {conn.label}
          </span>
          <button type="button" className="ghost v2-xs-btn" onClick={() => void refreshHome()}>
            刷新
          </button>
          <button
            type="button"
            className="ghost v2-xs-btn"
            data-action="open-landing-from-settings"
            onClick={() => onOpenLanding?.(modalSessionId)}
          >
            打开引导页
          </button>
        </div>
      </div>

      {onboarding?.session_cleanup_pending && (
        <div className="landing-banner warn" role="status" data-home-cleanup-pending="true">
          安全存储仍有旧登录凭据等待清理（session_cleanup_pending），系统会在下次安全存储可用时自动重试；也可点击「重置引导」再次尝试清理。
        </div>
      )}

      {error && (
        <div className="host-note" role="alert" data-home-relay-error="true">
          {error}
        </div>
      )}

      {/* 1. Live Home & Route Identity */}
      <div className="sub-card info-card home-relay-status-card">
        <div className="kv-row">
          <span>Home 模式 / 运行角色</span>
          <span className="kv-value">
            {homeStatus?.home_mode ?? "未选择"} · {homeStatus?.daemon_role_mode ?? "—"}
          </span>
        </div>
        {homeStatus?.home.home_id && (
          <div className="kv-row">
            <span>Home ID</span>
            <code className="kv-value" data-home-id={homeStatus.home.home_id}>
              {homeStatus.home.home_id}
            </code>
          </div>
        )}
        {homeStatus?.home.security_code && (
          <div className="kv-row">
            <span>证书核验码（5 组 20 位十六进制）</span>
            <code className="kv-value" data-home-security-code={homeStatus.home.security_code}>
              {homeStatus.home.security_code}
            </code>
          </div>
        )}
        {homeStatus?.home.home_cert_fp && (
          <div className="kv-row">
            <span>证书指纹</span>
            <code className="kv-value" title={homeStatus.home.home_cert_fp}>
              {homeStatus.home.home_cert_fp.slice(0, 16)}…{homeStatus.home.home_cert_fp.slice(-8)}
            </code>
          </div>
        )}
        <div className="kv-row">
          <span>局域网 / 自动启动</span>
          <span className="kv-value">
            LAN {homeStatus?.lan_access ? "开启" : "关闭"} · 自启{" "}
            {homeStatus?.autostart ? "开启" : "关闭"}
          </span>
        </div>
        {homeStatus?.relay && (
          <div className="kv-row">
            <span>当前盲中继</span>
            <span className="kv-value">
              <code>{homeStatus.relay.url}</code> ·{" "}
              {homeStatus.relay.enabled ? "已启用" : "已停用"} · 零知识盲转发
            </span>
          </div>
        )}
        {homeStatus?.error && (
          <div className="kv-row">
            <span>诊断状态</span>
            <span className="kv-value">{describeOnboardingError(homeStatus.error)}</span>
          </div>
        )}
      </div>

      {!canManageLocal && homeStatus && (
        <div className="sub-card info-card" data-home-nonlocal-notice="true">
          <strong>当前非本机 Home 模式</strong>
          <div className="v2-muted-note">
            {homeStatus.daemon_role_mode === "paired-remote"
              ? "当前进程以 paired-remote 副本角色运行，盲中继与配对载荷需在权威 Home 设备上配置。"
              : `当前已选择 ${homeStatus.home_mode} 模式；本机 Home 盲中继与配对载荷已禁用。如需连接远端 Home，请使用 paired-remote 角色及独立状态目录重启。`}
          </div>
        </div>
      )}

      {/* 2. Blind Relay Configurator (only when daemon actually runs local Home) */}
      {canManageLocal && (
        <div className="sub-card info-card home-relay-form-card">
          <div className="landing-card-head">
            <strong>配置盲中继</strong>
            <button
              type="button"
              className="ghost v2-xs-btn"
              onClick={() => setShowCaInput((v) => !v)}
            >
              {showCaInput ? "收起 CA 证书" : "可选：自建 CA 公钥"}
            </button>
          </div>
          <div className="landing-inline-form">
            <input
              type="url"
              data-input="home-relay-url"
              value={relayUrl}
              onChange={(e) => {
                relayDirtyRef.current = true;
                setRelayUrl(e.target.value);
              }}
              placeholder="wss://relay.example.com"
              aria-label="盲中继地址"
              {...ime.handlers}
            />
            <button
              type="button"
              className="primary v2-mini-btn"
              data-action="home-save-relay"
              disabled={busy}
              onClick={() => void handleConfigureRelay("save")}
            >
              保存应用
            </button>
          </div>
          <div className="landing-checks-row">
            <label className="landing-check">
              <input
                type="checkbox"
                checked={relayEnabled}
                onChange={(e) => {
                  relayDirtyRef.current = true;
                  setRelayEnabled(e.target.checked);
                }}
              />
              <span>启用盲中继</span>
            </label>
            <label className="landing-check">
              <input
                type="checkbox"
                checked={relayStartHome}
                onChange={(e) => {
                  relayDirtyRef.current = true;
                  setRelayStartHome(e.target.checked);
                }}
              />
              <span>随守护进程自动启动</span>
            </label>
            <label className="landing-check">
              <input
                type="checkbox"
                data-input="home-relay-loopback"
                checked={relayLoopback}
                onChange={(e) => {
                  relayDirtyRef.current = true;
                  setRelayLoopback(e.target.checked);
                }}
              />
              <span>允许回环 ws:// 调试</span>
            </label>
          </div>
          {showCaInput && (
            <label className="landing-advanced-box">
              <span>自建中继 CA 公钥（X.509 PEM）</span>
              <textarea
                rows={3}
                value={relayCaPem}
                onChange={(e) => {
                  relayDirtyRef.current = true;
                  setRelayCaPem(e.target.value);
                }}
                placeholder="-----BEGIN CERTIFICATE-----"
                {...ime.handlers}
              />
            </label>
          )}
          {homeStatus?.relay && (
            <div className="home-relay-btn-row">
              {homeStatus.relay.enabled && (
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="home-disable-relay"
                  disabled={busy}
                  onClick={() => void handleConfigureRelay("disable")}
                >
                  仅停用中继
                </button>
              )}
              <button
                type="button"
                className="ghost v2-xs-btn"
                data-action="home-remove-relay"
                disabled={busy}
                onClick={() => void handleConfigureRelay("remove")}
              >
                移除中继配置
              </button>
            </div>
          )}
        </div>
      )}

      {/* 3. Cross-network Pairing Payload */}
      {canManageLocal && (
        <div className="sub-card info-card home-relay-pairing-card">
          <div className="landing-card-head">
            <strong>跨设备配对载荷</strong>
            <button
              type="button"
              className="primary v2-mini-btn"
              data-action="home-generate-pairing-payload"
              disabled={busy}
              onClick={() => void handleGeneratePayload()}
            >
              生成配对载荷
            </button>
          </div>

          {pairingInvalidReason && !pairingPayload && (
            <div className="v2-muted-note" data-pairing-invalidated={pairingInvalidReason}>
              {pairingInvalidReason === "expired"
                ? "上一份配对载荷已超过 120 秒有效期，已自动失效，请重新生成。"
                : "网络或盲中继路由已发生变更，上一份配对载荷已失效，请重新生成。"}
            </div>
          )}

          {pairingPayload && payloadState.usable && (
            <div className="home-pairing-result" data-home-pairing-payload="true">
              {qrEncodeResult.svg ? (
                <div className="wv-qr home-qr-box" aria-label="Home 配对二维码">
                  <svg
                    viewBox={`0 0 ${qrEncodeResult.svg.viewBoxSize} ${qrEncodeResult.svg.viewBoxSize}`}
                    role="img"
                    aria-label="Home 配对二维码"
                  >
                    <rect
                      width={qrEncodeResult.svg.viewBoxSize}
                      height={qrEncodeResult.svg.viewBoxSize}
                      fill="#ffffff"
                    />
                    <path d={qrEncodeResult.svg.svgPath} fill="#111827" />
                  </svg>
                </div>
              ) : (
                qrEncodeResult.error && (
                  <div className="landing-banner warn" role="status" data-qr-encode-error="true">
                    {qrEncodeResult.error}
                  </div>
                )
              )}
              <div className="home-pairing-meta">
                <div className="kv-row">
                  <span>证书核验码（5 组 20 位十六进制）</span>
                  <code className="kv-value" data-pairing-security-code={pairingPayload.security_code}>
                    {pairingPayload.security_code}
                  </code>
                </div>
                <div className="kv-row">
                  <span>剩余有效期</span>
                  <span className="kv-value" data-pairing-remaining-secs={payloadState.remainingSecs}>
                    剩余 {payloadState.remainingSecs} 秒（配对时另需核对 6 位数字确认码）
                  </span>
                </div>
                <div className="kv-row">
                  <span>可达路径</span>
                  <span className="kv-value">
                    {pairingPayload.reach.lan ? "LAN " : ""}
                    {pairingPayload.reach.relay ? "盲中继 " : ""}
                    {pairingPayload.reach.loopback_only ? "仅本机回环" : ""}
                  </span>
                </div>
                {pairingPayload.relay_error && (
                  <div className="v2-muted-note">
                    中继提示：{describeOnboardingError(pairingPayload.relay_error)}
                  </div>
                )}
                <textarea
                  readOnly
                  rows={3}
                  className="home-payload-text"
                  aria-label="配对载荷文本"
                  value={pairingPayload.payload}
                />
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="home-copy-pairing-payload"
                  disabled={!payloadState.usable}
                  onClick={handleCopyPayload}
                >
                  {copiedPayload ? "已复制载荷" : "复制配对载荷"}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 4. Paginated Device Directory & 3-Party Revocation */}
      <div className="sub-card info-card home-devices-card" data-home-devices="true">
        <div className="landing-card-head">
          <strong>
            设备目录（已加载 {directoryRows.length} / 共 {totalDevices} 台）
          </strong>
          <button
            type="button"
            className="ghost v2-xs-btn"
            disabled={loadingDevices}
            onClick={() => void loadDevicesPage(0, false)}
          >
            {loadingDevices ? "加载中…" : "刷新列表"}
          </button>
        </div>

        {directoryStale && (
          <div className="landing-banner warn" role="status" data-devices-stale="true">
            账号登录状态已变更，旧设备目录与待确认操作已清空，请点击「刷新列表」加载当前账号设备。
          </div>
        )}

        {devicesAccountErr && !directoryStale && (
          <div className="v2-muted-note" data-devices-account-error="true">
            账号目录离线提示：{describeOnboardingError(devicesAccountErr)}（当前展示本地缓存）
          </div>
        )}

        <div className="home-device-list">
          {directoryRows.map((row, idx) => {
            const d = row.device;
            const sources = row.sources;
            const isSelf = d.device_id === thisDeviceId;
            const hasKeyConflict =
              sources.includes("key_conflict") ||
              directoryRows.some(
                (other) =>
                  other.rowKey !== row.rowKey &&
                  other.device.device_id === d.device_id
              );
            const confirming =
              confirmRevoke !== null &&
              confirmRevoke.deviceId === d.device_id &&
              confirmRevoke.scopeKey === accountScopeKey &&
              confirmRevoke.loginEpoch === currentLoginEpoch &&
              confirmRevoke.deviceKey === (d.ed25519_pubkey ?? null) &&
              confirmRevoke.targetSource === row.targetSource;
            const badgeKind = classifyDeviceRevocationBadge(
              d,
              sources,
              revocationReport,
              currentLoginEpoch
            );
            return (
              <div
                key={`${row.rowKey}:${idx}`}
                className="home-device-row"
                data-home-device-id={d.device_id}
                data-home-device-key={d.ed25519_pubkey ?? ""}
                data-home-device-source={row.targetSource}
              >
                <div className="home-device-info">
                  <div className="home-device-title">
                    <span
                      className={`sidebar-status-dot ${
                        badgeKind === "home_revoked"
                          ? "danger"
                          : badgeKind === "account_only_revoked" || hasKeyConflict
                            ? "warn"
                            : d.online
                              ? "ok"
                              : "idle"
                      }`}
                      aria-hidden="true"
                    />
                    <strong>{d.display_name || d.device_id}</strong>
                    {isSelf && <span className="v2-tag ok">当前设备</span>}
                    {hasKeyConflict && (
                      <span className="host-chip host-warn" data-device-key-conflict="true">
                        公钥冲突（按端/公钥独立核对）
                      </span>
                    )}
                    {badgeKind === "home_revoked" && (
                      <span className="host-chip host-error" data-device-revocation-badge="home">
                        访问已吊销
                      </span>
                    )}
                    {badgeKind === "account_only_revoked" && (
                      <span className="host-chip host-warn" data-device-revocation-badge="account_only">
                        账号目录已标吊销（非 Home 裁决）
                      </span>
                    )}
                  </div>
                  <div className="v2-muted-note">
                    <code>{d.device_id}</code> · {d.platform} · {d.role}
                    {d.ed25519_pubkey
                      ? ` · 公钥 ${d.ed25519_pubkey.slice(0, 8)}…`
                      : " · 无公钥（按该端独立核对）"}
                    {sources.length > 0 &&
                      ` · 来源：${sources
                        .filter((s) => s !== "key_conflict")
                        .map((s) => SOURCE_BADGES[s] ?? s)
                        .join(" / ")}`}
                  </div>
                </div>
                <div className="home-device-actions">
                  {confirming ? (
                    <>
                      <button
                        type="button"
                        className="v2-mini-btn danger"
                        data-action={`confirm-revoke-${d.device_id}`}
                        disabled={busy || directoryStale}
                        onClick={() => void handleRevokeDevice(confirmRevoke)}
                      >
                        确认吊销
                      </button>
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        onClick={() => setConfirmRevoke(null)}
                      >
                        取消
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action={`revoke-device-${d.device_id}`}
                      disabled={busy || isSelf || directoryStale}
                      title={isSelf ? "不能吊销当前设备，请使用重置引导/登出" : "吊销该设备访问权限"}
                      onClick={() =>
                        setConfirmRevoke({
                          deviceId: d.device_id,
                          scopeKey: accountScopeKey,
                          loginEpoch: directoryLoginEpoch,
                          deviceKey: d.ed25519_pubkey ?? null,
                          targetSource: row.targetSource,
                        })
                      }
                    >
                      吊销访问
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {nextOffset !== null && !directoryStale && (
          <button
            type="button"
            className="ghost block"
            data-action="home-devices-next"
            disabled={loadingDevices}
            onClick={() => void loadDevicesPage(nextOffset, true)}
          >
            加载更多设备（从第 {nextOffset + 1} 台起）
          </button>
        )}

        {legacyPendingRows.length > 0 && !directoryStale && (
          <div className="home-revocation-card" data-legacy-pending-list="true">
            <div className="landing-card-head">
              <strong>
                历史遗留待办与按来源重确认（{legacyPendingRows.length} / {legacyTotal}）
              </strong>
              <span className="host-chip host-warn">与当前设备列表分开追踪</span>
            </div>
            <p className="v2-muted-note">
              旧版无公钥待办绝不会仅凭设备名自动跨端合并或吊销；请按来源分别核对确认，已确认但仍有未结历史中继票据的记录会在此持续显示直到中继确认。
            </p>
            <div className="home-device-list">
              {legacyPendingRows.map((item) => {
                const desc = describeLegacyPendingItem(item);
                const confirmingHome =
                  confirmRevoke?.fromLegacy === true &&
                  confirmRevoke.deviceId === item.device_id &&
                  confirmRevoke.targetSource === "home" &&
                  confirmRevoke.scopeKey === accountScopeKey &&
                  confirmRevoke.loginEpoch === currentLoginEpoch;
                const confirmingAccount =
                  confirmRevoke?.fromLegacy === true &&
                  confirmRevoke.deviceId === item.device_id &&
                  confirmRevoke.targetSource === "account" &&
                  confirmRevoke.scopeKey === accountScopeKey &&
                  confirmRevoke.loginEpoch === currentLoginEpoch;
                return (
                  <div
                    key={desc.key}
                    className="home-device-row"
                    data-legacy-device-id={item.device_id}
                    data-legacy-reconfirmation-required={String(item.reconfirmation_required)}
                    data-legacy-relay-pending={String(desc.hasPendingRelay)}
                  >
                    <div className="home-device-info">
                      <div className="home-device-title">
                        <span className="sidebar-status-dot warn" aria-hidden="true" />
                        <code>{item.device_id}</code>
                        <span className="host-chip host-warn">{desc.badgeText}</span>
                      </div>
                      <div className="v2-muted-note">{desc.detailText}</div>
                      <div className="v2-muted-note">
                        Home: {item.home} · 账号: {item.account} · 中继: {item.relay}
                        {desc.relayTicketLabels.length > 0 &&
                          ` · 待确认票据：${desc.relayTicketLabels.join("；")}`}
                        {item.pending_relays_truncated &&
                          `（共 ${item.pending_relays_total ?? desc.unconfirmedRelayCount} 条）`}
                      </div>
                    </div>
                    <div className="home-device-actions">
                      {desc.needsHomeConfirm &&
                        (confirmingHome ? (
                          <>
                            <button
                              type="button"
                              className="v2-mini-btn danger"
                              data-action={`confirm-reconfirm-home-${item.device_id}`}
                              disabled={busy || directoryStale}
                              onClick={() => void handleRevokeDevice(confirmRevoke)}
                            >
                              确认仅吊销 Home 端
                            </button>
                            <button
                              type="button"
                              className="ghost v2-xs-btn"
                              onClick={() => setConfirmRevoke(null)}
                            >
                              取消
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="ghost v2-xs-btn"
                            data-action={`reconfirm-legacy-home-${item.device_id}`}
                            disabled={busy || directoryStale}
                            onClick={() =>
                              setConfirmRevoke({
                                deviceId: item.device_id,
                                scopeKey: accountScopeKey,
                                loginEpoch: directoryLoginEpoch,
                                deviceKey: null,
                                targetSource: "home",
                                fromLegacy: true,
                              })
                            }
                          >
                            按 Home 端重确认
                          </button>
                        ))}
                      {desc.needsAccountConfirm &&
                        (confirmingAccount ? (
                          <>
                            <button
                              type="button"
                              className="v2-mini-btn danger"
                              data-action={`confirm-reconfirm-account-${item.device_id}`}
                              disabled={busy || directoryStale}
                              onClick={() => void handleRevokeDevice(confirmRevoke)}
                            >
                              确认仅吊销账号目录
                            </button>
                            <button
                              type="button"
                              className="ghost v2-xs-btn"
                              onClick={() => setConfirmRevoke(null)}
                            >
                              取消
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="ghost v2-xs-btn"
                            data-action={`reconfirm-legacy-account-${item.device_id}`}
                            disabled={busy || directoryStale}
                            onClick={() =>
                              setConfirmRevoke({
                                deviceId: item.device_id,
                                scopeKey: accountScopeKey,
                                loginEpoch: directoryLoginEpoch,
                                deviceKey: null,
                                targetSource: "account",
                                fromLegacy: true,
                              })
                            }
                          >
                            按账号目录重确认
                          </button>
                        ))}
                    </div>
                  </div>
                );
              })}
            </div>
            {legacyNextOffset !== null && (
              <button
                type="button"
                className="ghost block"
                data-action="home-legacy-pending-next"
                disabled={loadingLegacyMore}
                onClick={() => void loadMoreLegacyPending(legacyNextOffset)}
              >
                {loadingLegacyMore
                  ? "加载历史待办中…"
                  : `加载更多历史待办（从第 ${legacyNextOffset + 1} 条起，共 ${legacyTotal} 条）`}
              </button>
            )}
          </div>
        )}

        {revocationReport && breakdown && (
          <div className="home-revocation-card" data-revocation-report="true">
            <div className="landing-card-head">
              <strong>
                设备吊销回执 · <code>{revocationReport.device_id}</code>
                {revocationReport.ed25519_pubkey
                  ? ` · 公钥 ${revocationReport.ed25519_pubkey.slice(0, 8)}…`
                  : revocationReport.ed25519_pubkey === null
                    ? " · 无公钥记录"
                    : ""}
              </strong>
              <span
                className={`host-chip ${
                  breakdown.confirmedRevoked && !breakdown.hasLegacyPending ? "host-ok" : "host-warn"
                }`}
                data-revocation-confirmed={String(breakdown.confirmedRevoked)}
                data-revocation-complete={String(breakdown.complete)}
                data-revocation-has-legacy-pending={String(breakdown.hasLegacyPending)}
                data-revocation-status-kind={breakdown.statusKind}
              >
                {breakdown.badgeText}
              </span>
            </div>
            <p className="v2-muted-note">{breakdown.summaryText}</p>
            <div className="home-revocation-grid">
              {breakdown.rows.map((row) => (
                <div
                  key={row.key}
                  className="home-revocation-row"
                  data-revocation-party={row.key}
                  data-revocation-step={row.step}
                >
                  <span>{row.label}</span>
                  <span className={`v2-tag ${row.tone === "ok" ? "ok" : ""}`}>
                    {row.statusText}
                  </span>
                  {row.error && (
                    <span className="home-revocation-err">
                      {describeOnboardingError(row.error)}
                    </span>
                  )}
                </div>
              ))}
            </div>
            {breakdown.hasLegacyPending && (
              <div className="landing-banner warn" data-revocation-legacy-pending="true">
                <strong>历史遗留未结义务（与本次单端结果分开记录）</strong>
                {breakdown.legacyPending.map((item) => {
                  const desc = describeLegacyPendingItem(item);
                  return (
                    <div key={desc.key} className="v2-muted-note">
                      <code>{item.device_id}</code>（{desc.badgeText}）：Home={item.home} / 账号=
                      {item.account} / 中继={item.relay}
                      {desc.relayTicketLabels.length > 0 &&
                        ` · 票据 ${desc.relayTicketLabels.join("；")}`}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      {/* 5. Onboarding Reset */}
      <div className="sub-card info-card home-reset-card">
        <div className="kv-row">
          <div>
            <strong>重置引导与登录状态</strong>
            <div className="v2-muted-note">
              当前状态：{onboarding?.completed ? "已完成引导" : "未完成引导"}（
              {onboarding?.auth_mode ?? "uninitialized"}）。重置将登出账号并重新进入 3 步引导，已配对设备与中继设置会保留。
            </div>
          </div>
          {confirmReset ? (
            <div className="home-relay-btn-row">
              <button
                type="button"
                className="v2-mini-btn danger"
                data-action="confirm-reset-onboarding"
                disabled={busy}
                onClick={() => void handleResetOnboarding()}
              >
                确认重置并重跑引导
              </button>
              <button
                type="button"
                className="ghost v2-xs-btn"
                onClick={() => setConfirmReset(false)}
              >
                取消
              </button>
            </div>
          ) : (
            <button
              type="button"
              className="ghost v2-xs-btn"
              data-action="home-reset-onboarding"
              disabled={busy}
              onClick={() => setConfirmReset(true)}
            >
              重置并重新运行引导
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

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
import { DevicesPairingPanel, type DeviceDirectory } from "./DevicesPairingPanel";
import { errorText } from "./errors";
import {
  buildDirectoryRows,
  canManageLocalHomeControls,
  checkDevicesPageEpoch,
  classifyDeviceRevocationBadge,
  deriveAccountScopeKey,
  describeLegacyPendingItem,
  type DirectoryDeviceRow,
  formatRevocationBreakdown,
  isPairingPayloadUsable,
  planLocalHomeSave,
  mergeLegacyPendingRows,
  shouldUpdateRevocationReport,
} from "./onboardingState";
import { encodeQr } from "./qr";
import { Confirm, Notice, Row, Section, Switch } from "./settingsUi";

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
  /** `step`: where the setup starts, 1 for the account and 2 for the relay. */
  onOpenLanding?: (expectedSessionId?: number, step?: 1 | 2) => void;
  onStatus: (text: string) => void;
  /** How many pairing requests and operations wait for the user. */
  onBadgeCount?: (count: number) => void;
}

interface PendingRevokeConfirm {
  deviceId: string;
  scopeKey: string;
  loginEpoch: string | null | undefined;
  deviceKey: string | null;
  targetSource: V2RevokeTargetSource;
  fromLegacy?: boolean;
  /** What the user was shown. */
  name: string;
}

/** Why the chosen place is not in use yet. Silent while it is. */
const ACTIVATION_NOTE: Partial<Record<V2HomeStatus["home_activation"]["state"], string>> = {
  needs_pairing: "还没有与它配对",
  connecting: "正在连接",
  revoked: "这台电脑已被移除，不能再访问",
  unavailable: "暂时无法使用",
};

/** What the user can do about a failure; the original text is shown next to it. */
function describeError(raw: string): string {
  if (raw.includes("ERR_ACCOUNT_CHANGED")) return "账号刚刚变过，请核对后重新操作";
  if (raw.includes("ERR_DEVICE_KEY_CONFLICT")) return "设备信息刚刚变过，请核对后重新移除";
  if (raw.includes("ERR_ACTIVE_TASKS_RUNNING")) return "还有任务在运行，请等它结束后再试";
  if (raw.includes("ERR_RELAY_")) return "连接不上中转服务，请检查网络";
  return "操作没有完成，请重试";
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
  onBadgeCount,
}: HomeRelayPanelProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [legacyPendingRows, setLegacyPendingRows] = useState<V2LegacyPendingRevocation[]>([]);
  const [legacyNextOffset, setLegacyNextOffset] = useState<number | null>(null);
  const [loadingLegacyMore, setLoadingLegacyMore] = useState(false);
  const [devicesAccountErr, setDevicesAccountErr] = useState<string | null>(null);
  const [directoryStale, setDirectoryStale] = useState(false);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState<PendingRevokeConfirm | null>(null);
  const [revocationReport, setRevocationReport] = useState<V2HomeRevokeDeviceResult | null>(null);

  // Onboarding reset confirm
  const [confirmReset, setConfirmReset] = useState<"account" | "cleanup" | null>(null);

  // Names of removed devices, for the report that outlives their row
  const removedNamesRef = useRef(new Map<string, string>());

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
      setError(errorText(err));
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
        setNextOffset(null);
        setLegacyPendingRows([]);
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
      setNextOffset(page.next_offset);
      setDevicesAccountErr(page.account_error);
    } catch (err) {
      if (!mountedRef.current || gen !== devicesGenRef.current) return;
      const msg = errorText(err);
      if (msg.includes("ERR_ACCOUNT_CHANGED")) {
        setDirectoryRows([]);
        setNextOffset(null);
        setLegacyPendingRows([]);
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
        setNextOffset(null);
        setLegacyPendingRows([]);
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
      setLegacyNextOffset(page.reconfirmation_next_offset ?? null);
    } catch (err) {
      if (!mountedRef.current || gen !== legacyGenRef.current) return;
      setError(errorText(err));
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
    setNextOffset(null);
    setLegacyPendingRows([]);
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

  /** The relay itself is chosen during setup; here it is only switched on and off. */
  const handleRelayEnabled = async (enabled: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const next = await window.wovra.v2HomeConfigureRelay({ enabled });
      if (!mountedRef.current) return;
      onHomeStatusChange?.(next);
    } catch (err) {
      if (mountedRef.current) setError(errorText(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  /** Gives up a choice that never took effect. What is set for this computer stays as it is. */
  const handleUseThisComputer = async () => {
    setBusy(true);
    setError(null);
    try {
      const { setModeInput } = planLocalHomeSave({
        currentHomeStatus: homeStatus,
        lanAccess: homeStatus?.lan_access ?? false,
        relayIntent: "unchanged",
        relayUrl: "",
        relayCaPem: "",
        relayLoopback: false,
        relayAutostart: false,
      });
      const next = await window.wovra.v2OnboardingSetHomeMode(setModeInput);
      if (!mountedRef.current) return;
      onOnboardingChange?.(next);
      await refreshHome();
      if (mountedRef.current) onStatus("已改为使用这台电脑");
    } catch (err) {
      if (mountedRef.current) setError(errorText(err));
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
    } catch (err) {
      if (!mountedRef.current) return;
      setError(errorText(err));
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
      onStatus("配对码已失效，请重新生成");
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
        () => onStatus("无法访问剪贴板")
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
      setError("ERR_ACCOUNT_CHANGED");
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
      removedNamesRef.current.set(confirm.deviceId, confirm.name);
      setRevocationReport(res);
      setConfirmRevoke(null);
      await loadDevicesPage(0, false);
      if (res.revoked) onStatus(`已移除 ${confirm.name}`);
      else if (confirm.targetSource === "account" && res.account === "revoked") {
        onStatus(`已从账号移除 ${confirm.name}`);
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = errorText(err);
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
      setConfirmReset(null);
      await refreshHome();
      if (!mountedRef.current) return;
      onStatus("已退出 Wovra 账号");
      // Guarded by original `modalSessionId`: if Settings was closed/replaced while awaiting, does NOT reopen Landing!
      onOpenLanding?.(modalSessionId);
    } catch (err) {
      if (!mountedRef.current) return;
      // Even when secret-store cleanup fails, DB state may already be reset -> always re-read via epoch-checked reader!
      setError(errorText(err));
      await onRefreshOnboardingAndHomeRef.current?.();
    } finally {
      if (mountedRef.current) {
        if (!succeeded) setConfirmReset(null);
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
      return { svg: null, error: errorText(err) };
    }
  }, [pairingPayload?.qr_payload, payloadState.usable]);

  const breakdown = useMemo(
    () => (revocationReport ? formatRevocationBreakdown(revocationReport) : null),
    [revocationReport]
  );

  const canManageLocal = canManageLocalHomeControls(homeStatus);
  const pairedRemote = homeStatus?.daemon_role_mode === "paired-remote";
  /** Another device was chosen in an earlier version, but this computer never worked with it. */
  const notSwitched =
    homeStatus !== null && !pairedRemote && homeStatus.home_mode === "remote_self_hosted_home";
  const activation = homeStatus?.home_activation ?? null;
  const signedIn = onboarding?.auth_mode === "signed_in";

  const isConfirming = (source: V2RevokeTargetSource, deviceId: string, key: string | null, fromLegacy = false) =>
    confirmRevoke !== null &&
    (confirmRevoke.fromLegacy === true) === fromLegacy &&
    confirmRevoke.deviceId === deviceId &&
    confirmRevoke.scopeKey === accountScopeKey &&
    confirmRevoke.loginEpoch === currentLoginEpoch &&
    confirmRevoke.deviceKey === key &&
    confirmRevoke.targetSource === source;

  const nameOf = (deviceId: string) =>
    directoryRows.find((r) => r.device.device_id === deviceId)?.device.display_name ||
    removedNamesRef.current.get(deviceId) ||
    deviceId;

  /** wovrad touches only the account then: whoever is paired with the device goes on letting it in. */
  const accountOnly = (source: V2RevokeTargetSource) => source === "account";
  const isPairedHere = (deviceId: string, paired?: ReadonlySet<string>) =>
    paired?.has(deviceId) === true ||
    directoryRows.some(
      (r) => r.device.device_id === deviceId && r.sources.includes("home") && !r.device.revoked
    );
  const afterAccountRemoval = (deviceId: string, paired?: ReadonlySet<string>) =>
    homeStatus?.daemon_role_mode === "paired-remote"
      ? `它可能仍能访问对话。要彻底断开，请在${homeStatus.remote?.target.display_name ? ` ${homeStatus.remote.target.display_name} ` : "保存对话的设备"}上移除它。`
      : isPairedHere(deviceId, paired)
        ? "它仍能访问这台电脑上的对话。要彻底断开，还要在「已配对的设备」中移除它。"
        : "它没有与这台电脑配对。如果与其他设备配对过，它仍能访问那里的对话，要彻底断开，请在那台设备上移除它。";

  const confirmBox = (
    confirm: PendingRevokeConfirm,
    action: string,
    paired?: ReadonlySet<string>
  ) => (
    <Confirm
      onCancel={() => setConfirmRevoke(null)}
      action={
        <button
          type="button"
          className="set-btn"
          data-kind="danger"
          data-action={action}
          disabled={busy || directoryStale}
          onClick={() => void handleRevokeDevice(confirm)}
        >
          {accountOnly(confirm.targetSource) ? "从账号移除" : "移除"}
        </button>
      }
    >
      {accountOnly(confirm.targetSource)
        ? `从账号移除 ${confirm.name}？只会删除账号中的记录。${afterAccountRemoval(confirm.deviceId, paired)}`
        : `移除 ${confirm.name}？它会立即断开，再次使用需要重新配对。`}
    </Confirm>
  );

  const hasKeyConflict = (row: DirectoryDeviceRow) =>
    row.sources.includes("key_conflict") ||
    directoryRows.some(
      (other) => other.rowKey !== row.rowKey && other.device.device_id === row.device.device_id
    );

  /** The button, the confirmation and the warning for one row, bound to its key and its source. */
  const removalFor = (row: DirectoryDeviceRow, paired?: ReadonlySet<string>) => {
    const d = row.device;
    const key = d.ed25519_pubkey ?? null;
    const confirming = isConfirming(row.targetSource, d.device_id, key);
    return {
      button: confirming ? null : (
        <button
          type="button"
          className="set-btn"
          data-action={`revoke-device-${d.device_id}`}
          disabled={busy || directoryStale}
          onClick={() =>
            setConfirmRevoke({
              deviceId: d.device_id,
              scopeKey: accountScopeKey,
              loginEpoch: directoryLoginEpoch,
              deviceKey: key,
              targetSource: row.targetSource,
              name: d.display_name || d.device_id,
            })
          }
        >
          {accountOnly(row.targetSource) ? "从账号移除" : "移除"}
        </button>
      ),
      confirm:
        confirming && confirmRevoke
          ? confirmBox(confirmRevoke, `confirm-revoke-${d.device_id}`, paired)
          : null,
      warning: hasKeyConflict(row) ? (
        <div className="set-note" data-tone="warn" data-device-key-conflict="true">
          有两台设备使用同一个标识，请分别核对。这一台
          {row.sources.includes("home") ? "在这里配对" : "来自账号"}
          {key ? `，密钥开头 ${key.slice(0, 8)}` : ""}
        </div>
      ) : null,
    };
  };

  const directoryRow = (row: DirectoryDeviceRow, paired: ReadonlySet<string>) => {
    const d = row.device;
    const removal = removalFor(row, paired);
    const isSelf = d.device_id === thisDeviceId;
    return (
      <Row
        key={row.rowKey}
        label={
          <>
            {isSelf ? "这台电脑" : d.display_name || d.device_id}
            {!isSelf && <span className="set-tag">{d.online ? "在线" : "离线"}</span>}
          </>
        }
        note={
          d.revoked ? "已从账号移除，保存对话的设备可能仍允许它访问" : undefined
        }
        tone="warn"
        data-home-device-id={d.device_id}
        data-home-device-key={d.ed25519_pubkey ?? ""}
        data-home-device-source={row.targetSource}
        below={
          <>
            {removal.warning}
            {removal.confirm}
          </>
        }
      >
        {isSelf ? null : removal.button}
      </Row>
    );
  };

  const legacyConfirmations = legacyPendingRows.flatMap((item) => {
    const desc = describeLegacyPendingItem(item);
    const sources: ("home" | "account")[] = [];
    if (desc.needsHomeConfirm) sources.push("home");
    if (desc.needsAccountConfirm) sources.push("account");
    return sources.map((source) => ({ item, source, key: `${desc.key}:${source}` }));
  });

  const directory: DeviceDirectory = {
    removal: (deviceId) => {
      const row = directoryRows.find(
        (r) => r.device.device_id === deviceId && r.sources.includes("home") && !r.device.revoked
      );
      return row ? removalFor(row) : null;
    },
    others: (shown, paired, withSelf) =>
      directoryRows
        .filter((row) => {
          if (row.device.device_id === thisDeviceId) return withSelf;
          if (shown.has(row.device.device_id) && row.sources.includes("home")) return false;
          const badge = classifyDeviceRevocationBadge(
            row.device,
            row.sources,
            revocationReport,
            currentLoginEpoch
          );
          if (badge === "home_revoked") return false;
          // Removed from the account. Where the conversations are kept here, the paired list says
          // who still gets in; anywhere else the user has to know that it might.
          return badge === "active" || homeStatus?.daemon_role_mode === "paired-remote";
        })
        .map((row) => directoryRow(row, paired)),
    after: nextOffset !== null && !directoryStale && (
      <button
        type="button"
        className="set-btn"
        data-kind="plain"
        data-action="home-devices-next"
        disabled={loadingDevices}
        onClick={() => void loadDevicesPage(nextOffset, true)}
      >
        加载更多
      </button>
    ),
  };

  // Only a daemon started for it works with another device; a choice alone changes nothing.
  const homeName = homeStatus?.remote?.target.display_name || "另一台设备";
  const activationNote = activation ? ACTIVATION_NOTE[activation.state] : undefined;
  const remoteError = homeStatus?.remote?.link.error ?? null;

  const pairing = canManageLocal && (
    <Row
      label="配对新设备"
      note={
        pairingInvalidReason && !pairingPayload ? (
          <span data-pairing-invalidated={pairingInvalidReason}>
            {pairingInvalidReason === "expired"
              ? "二维码已过期，请重新生成"
              : "网络已变化，请重新生成二维码"}
          </span>
        ) : undefined
      }
      tone="warn"
      below={
        pairingPayload &&
        payloadState.usable && (
          <div className="set-pairing" data-home-pairing-payload="true">
            {qrEncodeResult.svg && (
              <div className="set-qr">
                <svg
                  viewBox={`0 0 ${qrEncodeResult.svg.viewBoxSize} ${qrEncodeResult.svg.viewBoxSize}`}
                  role="img"
                  aria-label="配对二维码"
                >
                  {/* A code is read by a camera: dark on white in every theme. */}
                  <rect
                    width={qrEncodeResult.svg.viewBoxSize}
                    height={qrEncodeResult.svg.viewBoxSize}
                    fill="#ffffff"
                  />
                  <path d={qrEncodeResult.svg.svgPath} fill="#111827" />
                </svg>
              </div>
            )}
            <div className="set-pairing-side">
              <span>用手机上的 Wovra 扫码</span>
              <div className="set-field">
                <span>核对码，应与手机上一致</span>
                <strong
                  className="set-code"
                  data-long="true"
                  data-pairing-security-code={pairingPayload.security_code}
                >
                  {pairingPayload.security_code}
                </strong>
              </div>
              <span className="set-note" data-pairing-remaining-secs={payloadState.remainingSecs}>
                剩余 {payloadState.remainingSecs} 秒
              </span>
              {pairingPayload.reach.loopback_only && (
                <span className="set-note" data-tone="warn">
                  这台电脑没有连上网络，其他设备无法连接
                </span>
              )}
              {!pairingPayload.reach.loopback_only && pairingPayload.relay_error && (
                <span className="set-note" data-tone="warn">
                  手机需要与这台电脑在同一网络
                </span>
              )}
              {qrEncodeResult.error && (
                <span className="set-note" data-tone="warn" data-qr-encode-error="true">
                  无法显示二维码，请复制配对码
                </span>
              )}
              <button
                type="button"
                className="set-btn"
                data-action="home-copy-pairing-payload"
                onClick={handleCopyPayload}
              >
                {copiedPayload ? "已复制" : "复制配对码"}
              </button>
            </div>
          </div>
        )
      }
    >
      <button
        type="button"
        className="set-btn"
        data-action="home-generate-pairing-payload"
        disabled={busy}
        onClick={() => void handleGeneratePayload()}
      >
        {pairingPayload || pairingInvalidReason ? "重新生成" : "显示二维码"}
      </button>
    </Row>
  );

  const accountName =
    onboarding?.account?.email ?? onboarding?.account?.display_name ?? "Wovra 账号";
  const resetBox = (
    <Confirm
      onCancel={() => setConfirmReset(null)}
      action={
        <button
          type="button"
          className="set-btn"
          data-kind="danger"
          data-action="confirm-reset-onboarding"
          disabled={busy}
          onClick={() => void handleResetOnboarding()}
        >
          {signedIn ? "退出登录" : "清除"}
        </button>
      }
    >
      {signedIn
        ? `退出 ${accountName}？这台电脑上的登录凭据会被清除，并重新开始设置。`
        : "清除旧的登录凭据？这台电脑会重新开始设置。"}
      {pairedRemote
        ? `与 ${homeName} 的连接会断开。`
        : "对话和已有配对会保留。"}
    </Confirm>
  );

  return (
    <div
      className="set"
      data-panel="home-relay"
      data-home-connection={homeStatus?.connection_state ?? "unknown"}
    >
      {error && (
        <Notice tone="error" data-home-relay-error="true" detail={error}>
          {describeError(error)}
        </Notice>
      )}
      {directoryStale && (
        <Notice
          data-devices-stale="true"
          actions={
            <button
              type="button"
              className="set-btn"
              disabled={loadingDevices}
              onClick={() => void loadDevicesPage(0, false)}
            >
              重新加载
            </button>
          }
        >
          账号已变更，请重新加载设备
        </Notice>
      )}
      {signedIn && devicesAccountErr && !directoryStale && (
        <Notice data-devices-account-error="true" detail={devicesAccountErr}>
          连接不上 Wovra 账号，设备列表可能不是最新的
        </Notice>
      )}
      {notSwitched && (
        <Notice
          data-home-not-switched="true"
          actions={
            <button
              type="button"
              className="set-btn"
              data-action="home-use-this-computer"
              disabled={busy}
              onClick={() => void handleUseThisComputer()}
            >
              使用这台电脑
            </button>
          }
        >
          没有连接到
          {homeStatus.remote?.target.display_name
            ? `「${homeStatus.remote.target.display_name}」`
            : "另一台设备"}
          ，对话仍保存在这台电脑上
        </Notice>
      )}
      {onboarding?.session_cleanup_pending && (
        <div className="set-notice" data-tone="warn" role="alert" data-home-cleanup-pending="true">
          <div className="set-row">
            <div className="set-row-text">这台电脑上还留有旧的登录凭据</div>
            {confirmReset !== "cleanup" && (
              <div className="set-row-control">
                <button
                  type="button"
                  className="set-btn"
                  data-action="home-retry-cleanup"
                  disabled={busy}
                  onClick={() => setConfirmReset("cleanup")}
                >
                  立即清除
                </button>
              </div>
            )}
          </div>
          {confirmReset === "cleanup" && resetBox}
        </div>
      )}
      {breakdown &&
        revocationReport &&
        !revocationReport.complete &&
        !revocationReport.reconfirmation_required && (
          <Notice
            data-revocation-device={revocationReport.device_id}
            data-revocation-revoked={revocationReport.revoked}
            data-revocation-complete={revocationReport.complete}
            detail={
              [
                revocationReport.home_error,
                revocationReport.relay_error,
                revocationReport.account_error,
              ]
                .filter(Boolean)
                .join("\n") || null
            }
          >
            {breakdown.confirmedRevoked
              ? `${nameOf(revocationReport.device_id)} 已断开，其余清理会自动完成`
              : `${nameOf(revocationReport.device_id)} 还没有完全移除，会自动重试`}
          </Notice>
        )}

      {legacyConfirmations.length > 0 && !directoryStale && (
        <Section title="未完成的移除">
          {legacyConfirmations.map(({ item, source, key }) => (
            <Row
              key={key}
              label={nameOf(item.device_id)}
              data-legacy-device-id={item.device_id}
              data-legacy-source={source}
              below={
                confirmRevoke &&
                isConfirming(source, item.device_id, null, true) &&
                confirmBox(confirmRevoke, `confirm-reconfirm-${source}-${item.device_id}`)
              }
            >
              <button
                type="button"
                className="set-btn"
                data-action={`reconfirm-legacy-${source}-${item.device_id}`}
                disabled={busy || directoryStale}
                onClick={() =>
                  setConfirmRevoke({
                    deviceId: item.device_id,
                    scopeKey: accountScopeKey,
                    loginEpoch: directoryLoginEpoch,
                    deviceKey: null,
                    targetSource: source,
                    fromLegacy: true,
                    name: nameOf(item.device_id),
                  })
                }
              >
                {source === "home" ? "断开访问" : "从账号移除"}
              </button>
            </Row>
          ))}
        </Section>
      )}
      {legacyNextOffset !== null && !directoryStale && (
        <button
          type="button"
          className="set-btn"
          data-kind="plain"
          data-action="home-legacy-pending-next"
          disabled={loadingLegacyMore}
          onClick={() => void loadMoreLegacyPending(legacyNextOffset)}
        >
          加载更多未完成的移除
        </button>
      )}

      <DevicesPairingPanel
        manageable={!pairedRemote && !notSwitched}
        directory={directory}
        onStatus={onStatus}
        onBadgeCount={onBadgeCount}
      >
        {pairing}
        {canManageLocal && homeStatus && (homeStatus.relay || onOpenLanding) && (
          <Row
            label="不在同一网络时也能连接"
            note={
              homeStatus.relay?.enabled && homeStatus.connection_state === "relay_error"
                ? "暂时连接不上，正在重试"
                : undefined
            }
            tone="warn"
            below={
              homeStatus.relay?.enabled &&
              homeStatus.connection_state === "relay_error" &&
              homeStatus.error && (
                <details>
                  <summary>详情</summary>
                  <pre>{homeStatus.error}</pre>
                </details>
              )
            }
          >
            {onOpenLanding && (
              <button
                type="button"
                className="set-btn"
                data-action="home-setup-relay"
                onClick={() => onOpenLanding(modalSessionId, 2)}
              >
                {homeStatus.relay ? "更改" : "设置"}
              </button>
            )}
            {homeStatus.relay && (
              <Switch
                label="不在同一网络时也能连接"
                checked={homeStatus.relay.enabled}
                disabled={busy}
                data-action={homeStatus.relay.enabled ? "home-disable-relay" : "home-enable-relay"}
                onChange={(on) => void handleRelayEnabled(on)}
              />
            )}
          </Row>
        )}
      </DevicesPairingPanel>

      {(pairedRemote || onboarding) && (
        <Section>
          {pairedRemote && (
            <Row
              label="对话保存在"
              note={activationNote}
              tone="warn"
              data-home-activation={activation?.state}
              below={
                activationNote &&
                (remoteError || activation?.message) && (
                  <details>
                    <summary>详情</summary>
                    <pre>{remoteError || activation?.message}</pre>
                  </details>
                )
              }
            >
              <span className="set-value">{homeName}</span>
            </Row>
          )}
          {signedIn && (
            <Row
              label="Wovra 账号"
              note={onboarding?.account?.session === "expired" ? "登录已过期，请退出后重新登录" : undefined}
              tone="warn"
              below={confirmReset === "account" && resetBox}
            >
              <span className="set-value">
                {onboarding?.account?.email ?? onboarding?.account?.display_name ?? "已登录"}
              </span>
              {confirmReset !== "account" && (
                <button
                  type="button"
                  className="set-btn"
                  data-action="home-reset-onboarding"
                  disabled={busy}
                  onClick={() => setConfirmReset("account")}
                >
                  退出登录
                </button>
              )}
            </Row>
          )}
          {onboarding && !signedIn && !pairedRemote && onOpenLanding && (
            <Row label="Wovra 账号">
              <button
                type="button"
                className="set-btn"
                data-action="open-landing-from-settings"
                onClick={() => onOpenLanding(modalSessionId, 1)}
              >
                登录
              </button>
            </Row>
          )}
        </Section>
      )}
    </div>
  );
}

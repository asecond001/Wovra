import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  V2DeviceDirectoryEntry,
  V2HomeDevicesPage,
  V2HomePairingPayload,
  V2HomeRevokeDeviceResult,
  V2HomeStatus,
  V2OnboardingStatus,
} from "../shared/types";
import { useIme } from "./ime";
import {
  describeOnboardingError,
  formatRevocationBreakdown,
} from "./onboardingState";
import { encodeQr } from "./qr";

export interface HomeRelayPanelProps {
  homeStatus: V2HomeStatus | null;
  onboarding: V2OnboardingStatus | null;
  onHomeStatusChange?: (next: V2HomeStatus) => void;
  onOnboardingChange?: (next: V2OnboardingStatus) => void;
  onOpenLanding?: () => void;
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

export function HomeRelayPanel({
  homeStatus,
  onboarding,
  onHomeStatusChange,
  onOnboardingChange,
  onOpenLanding,
  onStatus,
}: HomeRelayPanelProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Relay editor state
  const [relayUrl, setRelayUrl] = useState(homeStatus?.relay?.url ?? "");
  const [relayEnabled, setRelayEnabled] = useState(homeStatus?.relay?.enabled ?? true);
  const [relayStartHome, setRelayStartHome] = useState(homeStatus?.autostart ?? true);
  const [relayLoopback, setRelayLoopback] = useState(
    homeStatus?.relay?.allow_insecure_loopback ?? false
  );
  const [relayCaPem, setRelayCaPem] = useState("");
  const [showCaInput, setShowCaInput] = useState(false);

  // Pairing payload
  const [pairingPayload, setPairingPayload] = useState<V2HomePairingPayload | null>(null);
  const [copiedPayload, setCopiedPayload] = useState(false);

  // Paginated devices & 3-party revocation
  const [devices, setDevices] = useState<V2DeviceDirectoryEntry[]>([]);
  const [knownFrom, setKnownFrom] = useState<Record<string, string[]>>({});
  const [thisDeviceId, setThisDeviceId] = useState("");
  const [totalDevices, setTotalDevices] = useState(0);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [devicesAccountErr, setDevicesAccountErr] = useState<string | null>(null);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revocationReport, setRevocationReport] = useState<V2HomeRevokeDeviceResult | null>(null);

  // Onboarding reset confirm
  const [confirmReset, setConfirmReset] = useState(false);

  const ime = useIme();
  const onHomeStatusChangeRef = useRef(onHomeStatusChange);
  onHomeStatusChangeRef.current = onHomeStatusChange;

  useEffect(() => {
    if (!homeStatus) return;
    if (homeStatus.relay) {
      setRelayUrl((cur) => cur || homeStatus.relay!.url);
      setRelayEnabled(homeStatus.relay.enabled);
      setRelayLoopback(homeStatus.relay.allow_insecure_loopback);
    }
    setRelayStartHome(homeStatus.autostart);
  }, [homeStatus]);

  const refreshHome = useCallback(async () => {
    try {
      const next = await window.wovra.v2HomeStatus();
      onHomeStatusChangeRef.current?.(next);
    } catch (err) {
      setError(describeOnboardingError(err));
    }
  }, []);

  const loadDevicesPage = useCallback(async (offset: number, append: boolean) => {
    setLoadingDevices(true);
    try {
      const page: V2HomeDevicesPage = await window.wovra.v2HomeDevices({ offset });
      setDevices((prev) => {
        if (!append) return page.devices;
        const seen = new Set(prev.map((d) => d.device_id));
        return [...prev, ...page.devices.filter((d) => !seen.has(d.device_id))];
      });
      setKnownFrom((prev) => (append ? { ...prev, ...page.known_from } : page.known_from));
      setThisDeviceId(page.this_device_id);
      setTotalDevices(page.total);
      setNextOffset(page.next_offset);
      setDevicesAccountErr(page.account_error);
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setLoadingDevices(false);
    }
  }, []);

  useEffect(() => {
    void refreshHome();
    void loadDevicesPage(0, false);
  }, [refreshHome, loadDevicesPage]);

  const handleConfigureRelay = async (mode: "save" | "disable" | "remove") => {
    setBusy(true);
    setError(null);
    try {
      let next: V2HomeStatus;
      if (mode === "remove") {
        next = await window.wovra.v2HomeConfigureRelay({ relay_url: null });
        setRelayUrl("");
        setRelayCaPem("");
        onStatus("已移除盲中继配置");
      } else if (mode === "disable") {
        next = await window.wovra.v2HomeConfigureRelay({ enabled: false });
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
        onStatus("盲中继配置已保存");
      }
      onHomeStatusChange?.(next);
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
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
      setPairingPayload(payload);
      setCopiedPayload(false);
      await refreshHome();
      onStatus(`已生成配对载荷（安全核验码 ${payload.security_code}）`);
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyPayload = () => {
    if (!pairingPayload) return;
    const text = pairingPayload.payload;
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text).then(
        () => {
          setCopiedPayload(true);
          window.setTimeout(() => setCopiedPayload(false), 1800);
        },
        () => onStatus("剪贴板不可用，请手动选中复制配对载荷")
      );
    }
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await window.wovra.v2HomeRevokeDevice(deviceId);
      setRevocationReport(res);
      setConfirmRevokeId(null);
      await loadDevicesPage(0, false);
      onStatus(
        res.revoked
          ? `设备 ${deviceId} 已在 Home 确认吊销`
          : `设备 ${deviceId} 吊销请求已记录，等待 Home 确认`
      );
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResetOnboarding = async () => {
    setBusy(true);
    setError(null);
    try {
      const next = await window.wovra.v2OnboardingReset();
      onOnboardingChange?.(next);
      setConfirmReset(false);
      await refreshHome();
      onStatus("已重置引导与登录状态，正在打开引导页");
      onOpenLanding?.();
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const qrSvg = useMemo(() => {
    if (!pairingPayload?.qr_payload) return null;
    try {
      return encodeQr(pairingPayload.qr_payload);
    } catch {
      return null;
    }
  }, [pairingPayload?.qr_payload]);

  const breakdown = useMemo(
    () => (revocationReport ? formatRevocationBreakdown(revocationReport) : null),
    [revocationReport]
  );

  const conn = CONNECTION_META[homeStatus?.connection_state ?? "relay_unconfigured"] ?? {
    label: homeStatus?.connection_state ?? "未知",
    chipClass: "host-pending",
  };

  return (
    <div className="home-relay-panel" data-panel="home-relay">
      <div className="home-relay-header">
        <div>
          <strong>Home 与零信任盲中继</strong>
          <div className="v2-muted-note">
            中继仅盲转发端到端 TLS 密文，不持有密钥且不可读取对话与代码（can_read_content: false）。
          </div>
        </div>
        <div className="home-relay-head-actions">
          <span className={`host-chip ${conn.chipClass}`} data-home-connection={homeStatus?.connection_state ?? "unknown"}>
            {conn.label}
          </span>
          <button type="button" className="ghost v2-xs-btn" onClick={() => void refreshHome()}>
            刷新
          </button>
          <button
            type="button"
            className="ghost v2-xs-btn"
            data-action="open-landing-from-settings"
            onClick={onOpenLanding}
          >
            打开引导页
          </button>
        </div>
      </div>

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
            <span>安全核验码</span>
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
              {homeStatus.relay.enabled ? "已启用" : "已停用"} · 零知识 (can_read_content:{" "}
              {String(homeStatus.relay.can_read_content)})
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

      {/* 2. Blind Relay Configurator */}
      {homeStatus?.daemon_role_mode !== "paired-remote" && (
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
              onChange={(e) => setRelayUrl(e.target.value)}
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
                onChange={(e) => setRelayEnabled(e.target.checked)}
              />
              <span>启用盲中继</span>
            </label>
            <label className="landing-check">
              <input
                type="checkbox"
                checked={relayStartHome}
                onChange={(e) => setRelayStartHome(e.target.checked)}
              />
              <span>随守护进程自动启动</span>
            </label>
            <label className="landing-check">
              <input
                type="checkbox"
                data-input="home-relay-loopback"
                checked={relayLoopback}
                onChange={(e) => setRelayLoopback(e.target.checked)}
              />
              <span>允许回环 ws:// 调试</span>
            </label>
          </div>
          {showCaInput && (
            <textarea
              rows={3}
              data-input="home-relay-ca"
              value={relayCaPem}
              onChange={(e) => setRelayCaPem(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----&#10;（仅允许 X.509 公钥证书，严禁粘贴私钥）"
              aria-label="盲中继 CA 证书"
              {...ime.handlers}
            />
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
      {homeStatus?.daemon_role_mode !== "paired-remote" && (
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
          {pairingPayload && (
            <div className="home-pairing-result" data-home-pairing-payload="true">
              {qrSvg && (
                <div className="wv-qr home-qr-box" aria-label="Home 配对二维码">
                  <svg
                    viewBox={`0 0 ${qrSvg.viewBoxSize} ${qrSvg.viewBoxSize}`}
                    role="img"
                    aria-label="Home 配对二维码"
                  >
                    <rect width={qrSvg.viewBoxSize} height={qrSvg.viewBoxSize} fill="#ffffff" />
                    <path d={qrSvg.svgPath} fill="#111827" />
                  </svg>
                </div>
              )}
              <div className="home-pairing-meta">
                <div className="kv-row">
                  <span>安全核验码</span>
                  <code className="kv-value" data-pairing-security-code={pairingPayload.security_code}>
                    {pairingPayload.security_code}
                  </code>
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
                <button type="button" className="ghost v2-xs-btn" onClick={handleCopyPayload}>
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
            设备目录（已加载 {devices.length} / 共 {totalDevices} 台）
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

        {devicesAccountErr && (
          <div className="v2-muted-note" data-devices-account-error="true">
            账号目录离线提示：{describeOnboardingError(devicesAccountErr)}（当前展示本地缓存）
          </div>
        )}

        <div className="home-device-list">
          {devices.map((d) => {
            const isSelf = d.device_id === thisDeviceId;
            const sources = knownFrom[d.device_id] ?? [];
            const confirming = confirmRevokeId === d.device_id;
            return (
              <div
                key={d.device_id}
                className="home-device-row"
                data-home-device-id={d.device_id}
              >
                <div className="home-device-info">
                  <div className="home-device-title">
                    <span
                      className={`sidebar-status-dot ${d.revoked ? "danger" : d.online ? "ok" : "idle"}`}
                      aria-hidden="true"
                    />
                    <strong>{d.display_name || d.device_id}</strong>
                    {isSelf && <span className="v2-tag ok">当前设备</span>}
                    {d.revoked && <span className="host-chip host-error">已吊销</span>}
                  </div>
                  <div className="v2-muted-note">
                    <code>{d.device_id}</code> · {d.platform} · {d.role}
                    {sources.length > 0 &&
                      ` · 来源：${sources.map((s) => SOURCE_BADGES[s] ?? s).join(" / ")}`}
                  </div>
                </div>
                <div className="home-device-actions">
                  {confirming ? (
                    <>
                      <button
                        type="button"
                        className="v2-mini-btn danger"
                        data-action={`confirm-revoke-${d.device_id}`}
                        disabled={busy}
                        onClick={() => void handleRevokeDevice(d.device_id)}
                      >
                        确认吊销
                      </button>
                      <button
                        type="button"
                        className="ghost v2-xs-btn"
                        onClick={() => setConfirmRevokeId(null)}
                      >
                        取消
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      data-action={`revoke-device-${d.device_id}`}
                      disabled={busy || isSelf}
                      title={isSelf ? "不能吊销当前设备，请使用重置引导/登出" : "吊销该设备访问权限"}
                      onClick={() => setConfirmRevokeId(d.device_id)}
                    >
                      吊销访问
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {nextOffset !== null && (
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

        {revocationReport && breakdown && (
          <div className="home-revocation-card" data-revocation-report="true">
            <div className="landing-card-head">
              <strong>
                设备吊销回执 · <code>{revocationReport.device_id}</code>
              </strong>
              <span
                className={`host-chip ${breakdown.confirmedRevoked ? "host-ok" : "host-warn"}`}
                data-revocation-confirmed={String(breakdown.confirmedRevoked)}
                data-revocation-complete={String(breakdown.complete)}
              >
                {breakdown.confirmedRevoked ? "Home 已确认吊销 (revoked=true)" : "未完成吊销 (revoked=false)"}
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

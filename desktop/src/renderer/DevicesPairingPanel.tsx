import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  M2ApprovalVerdict,
  M2Device,
  M2DeviceRole,
  M2HomeStatus,
  M2PairingInvite,
  M2PendingApproval,
  M2PendingPairing,
  M2SessionAccess,
} from "../shared/types";
import { errorText } from "./errors";
import { encodeQr } from "./qr";

const POLL_MS = 2_000;
const INVITE_TTL_SECS = 120;

const ROLE_OPTIONS: readonly { role: M2DeviceRole; label: string }[] = [
  { role: "read", label: "只读 (read)" },
  { role: "submit", label: "提交任务 (submit)" },
  { role: "approve", label: "在线审批 (approve)" },
  { role: "execute", label: "执行节点 (execute)" },
  { role: "manage", label: "设备管理 (manage)" },
];

interface PairingDraft {
  shortCode: string;
  roles: M2DeviceRole[];
  accessMode: "only" | "all";
  sessionsText: string;
  confirmAllSessions: boolean;
}

interface DeviceAccessDraft {
  accessMode: "only" | "all";
  sessionsText: string;
  confirmAllSessions: boolean;
}

function formatCountdown(expiresAtMs: number | null, nowMs: number): {
  text: string;
  expired: boolean;
} {
  if (expiresAtMs === null) return { text: "无期限", expired: false };
  const rem = Math.ceil((expiresAtMs - nowMs) / 1000);
  if (rem <= 0) return { text: "已过期", expired: true };
  const mins = Math.floor(rem / 60);
  const secs = rem % 60;
  return {
    text: mins > 0 ? `${mins}m ${String(secs).padStart(2, "0")}s` : `${secs}s`,
    expired: false,
  };
}

function parseSessionList(raw: string): string[] {
  return raw
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function describeSessionAccess(access: M2SessionAccess): string {
  if (access.mode === "all") return "全部会话 (all)";
  if (access.sessions.length === 0) return "无会话权限 (only: 空)";
  return `仅限会话 (${access.sessions.join(", ")})`;
}

function isLoopbackAddr(addr: string | null): boolean {
  if (!addr) return false;
  return /^(127\.|localhost:|\[::1\]:)/i.test(addr.trim());
}

function describeApprovalStatus(status: string): { label: string; chipClass: string } {
  switch (status) {
    case "approved":
      return { label: "已批准", chipClass: "host-ok" };
    case "denied":
    case "rejected":
      return { label: "已拒绝", chipClass: "host-error" };
    case "expired":
      return { label: "已过期", chipClass: "host-warn" };
    default:
      return { label: status, chipClass: "host-pending" };
  }
}

/** Explains M2 approval conflict/policy errors clearly while keeping the exact daemon code. */
function describeApprovalError(err: unknown): string {
  const raw = errorText(err);
  if (/VERSION_CONFLICT|APPROVAL_CONFLICT|ALREADY_DECIDED|STALE/i.test(raw)) {
    return `审批并发冲突（已被其他设备裁决或状态已变化）：${raw}`;
  }
  if (/POLICY_GENERATION|PERMISSIONS CHANGED/i.test(raw)) {
    return `策略代次已变更（设备权限或撤权已更新，需按新代次重新核对）：${raw}`;
  }
  if (/DIGEST|DIFFERS FROM WHAT WAS SHOWN/i.test(raw)) {
    return `审批摘要不匹配，已拒绝执行：${raw}`;
  }
  if (/EXPIRED/i.test(raw)) {
    return `审批已过期，无法执行：${raw}`;
  }
  return `审批操作失败：${raw}`;
}

export function DevicesPairingPanel({
  onStatus,
  onBadgeCount,
}: {
  onStatus: (text: string) => void;
  onBadgeCount?: (count: number) => void;
}) {
  const [home, setHome] = useState<M2HomeStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // LAN bind host & fixed port options (empty = let wovrad auto-detect LAN bind)
  const [bindHost, setBindHost] = useState("");
  const [pairingPort, setPairingPort] = useState("");
  const [syncPort, setSyncPort] = useState("");

  // Active 2-minute invite
  const [invite, setInvite] = useState<M2PairingInvite | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Per-pairing approval inputs
  const [pairingDrafts, setPairingDrafts] = useState<Record<string, PairingDraft>>({});
  // Per-device explicit session_access editor + revoke confirmation
  const [deviceDrafts, setDeviceDrafts] = useState<Record<string, DeviceAccessDraft>>({});
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);

  // Online approval conflict / error alert (host-fixed styling)
  const [approvalError, setApprovalError] = useState<string | null>(null);

  const inFlight = useRef<Promise<M2HomeStatus> | null>(null);
  const fetchStatus = useCallback((): Promise<M2HomeStatus> => {
    inFlight.current ??= window.wovra
      .m2HomeStatus()
      .then((next) => {
        setHome(next);
        setLoadError(null);
        onBadgeCount?.(next.pending_pairings.length + next.pending_approvals.length);
        return next;
      })
      .catch((err: unknown) => {
        setLoadError(errorText(err));
        throw err;
      })
      .finally(() => {
        inFlight.current = null;
      });
    return inFlight.current;
  }, [onBadgeCount]);

  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      try {
        await fetchStatus();
      } catch {
        // Shown inline via `loadError`; never disrupts M1 panels.
      }
      if (!stopped) timer = window.setTimeout(tick, POLL_MS);
    };
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [fetchStatus]);

  // 1-second clock for invite, pairing, and approval countdowns.
  const hasCountdown =
    invite !== null ||
    (home?.pending_pairings.some((p) => p.expires_at_ms !== null) ?? false) ||
    (home?.pending_approvals.some((a) => a.expires_at_ms !== null) ?? false);
  useEffect(() => {
    if (!hasCountdown) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1_000);
    return () => window.clearInterval(id);
  }, [hasCountdown]);

  const runAction = async (
    label: string,
    fn: () => Promise<string>,
    onError?: (err: unknown) => void
  ) => {
    if (busy) return;
    setBusy(true);
    try {
      const msg = await fn();
      await fetchStatus().catch(() => undefined);
      onStatus(msg);
    } catch (err) {
      onError?.(err);
      await fetchStatus().catch(() => undefined);
      onStatus(`${label}失败: ${errorText(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const startHome = () =>
    runAction("启动 Home 服务", async () => {
      const input: { bind_host?: string; pairing_port?: number; sync_port?: number } = {};
      if (bindHost.trim()) input.bind_host = bindHost.trim();
      if (pairingPort.trim()) {
        const p = Number(pairingPort.trim());
        if (!Number.isInteger(p) || p < 0 || p > 65535) {
          throw new Error("pairing_port 必须是 0–65535 的整数");
        }
        input.pairing_port = p;
      }
      if (syncPort.trim()) {
        const p = Number(syncPort.trim());
        if (!Number.isInteger(p) || p < 0 || p > 65535) {
          throw new Error("sync_port 必须是 0–65535 的整数");
        }
        input.sync_port = p;
      }
      const next = await window.wovra.m2HomeStart(input);
      setHome(next);
      return `Home 服务已启动（sync: ${next.sync_addr ?? "—"}，pairing: ${next.pairing_addr ?? "—"}）`;
    });

  const stopHome = () =>
    runAction("停止 Home 服务", async () => {
      const next = await window.wovra.m2HomeStop();
      setHome(next);
      setInvite(null);
      return "Home 服务已停止";
    });

  const createInvite = () =>
    runAction("生成配对邀请", async () => {
      const inv = await window.wovra.m2CreateInvite({ ttl_secs: INVITE_TTL_SECS });
      setInvite(inv);
      setNowMs(Date.now());
      return `已生成单次配对邀请 ${inv.invite_id}（有效期 ${INVITE_TTL_SECS} 秒）`;
    });

  const copyText = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      onStatus(`已复制${label}`);
    } catch {
      onStatus(`无法访问剪贴板，请手动复制${label}`);
    }
  };

  const draftForPairing = (p: M2PendingPairing): PairingDraft =>
    pairingDrafts[p.pairing_id] ?? {
      shortCode: "",
      roles: p.requested_roles.length > 0 ? [...p.requested_roles] : ["read", "submit"],
      accessMode: "only",
      sessionsText: "main",
      confirmAllSessions: false,
    };

  const updatePairingDraft = (p: M2PendingPairing, patch: Partial<PairingDraft>) => {
    setPairingDrafts((prev) => ({
      ...prev,
      [p.pairing_id]: { ...draftForPairing(p), ...patch },
    }));
  };

  const togglePairingRole = (p: M2PendingPairing, role: M2DeviceRole) => {
    const cur = draftForPairing(p);
    const next = cur.roles.includes(role)
      ? cur.roles.filter((r) => r !== role)
      : [...cur.roles, role];
    updatePairingDraft(p, { roles: next });
  };

  const approvePairing = (p: M2PendingPairing) =>
    runAction("核对短码并签发", async () => {
      const d = draftForPairing(p);
      const code = d.shortCode.trim();
      if (!code) throw new Error("请输入手机端显示的 6 位核对短码");
      if (d.roles.length === 0) throw new Error("请至少选择一个设备分权角色");
      if (d.accessMode === "all" && !d.confirmAllSessions) {
        throw new Error("开放全部会话前请先勾选二次确认");
      }
      const session_access: M2SessionAccess =
        d.accessMode === "all"
          ? { mode: "all" }
          : { mode: "only", sessions: parseSessionList(d.sessionsText) };
      const res = await window.wovra.m2ApprovePairing({
        pairing_id: p.pairing_id,
        short_code: code,
        roles: d.roles,
        session_access,
      });
      setPairingDrafts((prev) => {
        const copy = { ...prev };
        delete copy[p.pairing_id];
        return copy;
      });
      return `已签发设备证书：${res.device_id || p.device_name}（角色: ${res.roles.join(", ")} · ${describeSessionAccess(res.session_access)}）`;
    });

  const rejectPairing = (pairingId: string) =>
    runAction("拒绝配对", async () => {
      await window.wovra.m2RejectPairing(pairingId);
      return `已拒绝配对请求 ${pairingId}`;
    });

  const revokeDevice = (deviceId: string) =>
    runAction("撤销设备", async () => {
      const res = await window.wovra.m2RevokeDevice(deviceId);
      setConfirmRevokeId(null);
      return `已撤销设备 ${deviceId}${
        res.policy_generation !== null ? `（policy_generation → ${res.policy_generation}）` : ""
      }`;
    });

  const draftForDevice = (dev: M2Device): DeviceAccessDraft =>
    deviceDrafts[dev.device_id] ?? {
      accessMode: dev.session_access.mode,
      sessionsText: dev.session_access.mode === "only" ? dev.session_access.sessions.join(", ") : "",
      confirmAllSessions: dev.session_access.mode === "all",
    };

  const updateDeviceDraft = (dev: M2Device, patch: Partial<DeviceAccessDraft>) => {
    setDeviceDrafts((prev) => ({
      ...prev,
      [dev.device_id]: { ...draftForDevice(dev), ...patch },
    }));
  };

  const saveDeviceSessions = (dev: M2Device) =>
    runAction("更新设备会话权限", async () => {
      const d = draftForDevice(dev);
      if (d.accessMode === "all" && !d.confirmAllSessions) {
        throw new Error("开放全部会话前请先勾选二次确认");
      }
      const session_access: M2SessionAccess =
        d.accessMode === "all"
          ? { mode: "all" }
          : { mode: "only", sessions: parseSessionList(d.sessionsText) };
      const res = await window.wovra.m2SetDeviceSessions(dev.device_id, session_access);
      setDeviceDrafts((prev) => {
        const copy = { ...prev };
        delete copy[dev.device_id];
        return copy;
      });
      return `已更新设备 ${dev.device_id} 会话权限: ${describeSessionAccess(res.session_access)}`;
    });

  const createTestApproval = () =>
    runAction("创建测试审批", async () => {
      const suffix = crypto.randomUUID().slice(0, 8);
      const created = await window.wovra.m2CreateTestApproval({
        task_id: `task-m2-${suffix}`,
        action_id: `act-${suffix}`,
        title: `联调在线审批 #${suffix}`,
        summary: "桌面与手机在线审批联调动作（可批准或拒绝）",
        diff_preview: "--- a/demo.txt\n+++ b/demo.txt\n@@ -1 +1 @@\n-old\n+new\n",
        ttl_secs: 180,
      });
      return `已创建联调审批 ${created.approval_id}`;
    });

  const decideApproval = (a: M2PendingApproval, verdict: M2ApprovalVerdict) =>
    runAction(
      verdict === "approve" ? "在线批准" : "在线拒绝",
      async () => {
        setApprovalError(null);
        const res = await window.wovra.m2DecideApproval({
          approval_id: a.approval_id,
          action_id: a.action_id,
          params_digest_hex: a.params_digest_hex,
          policy_generation: a.policy_generation,
          verdict,
        });
        return `审批 ${a.approval_id} 已${verdict === "approve" ? "批准" : "拒绝"}（终态: ${res.status}${
          res.decided_by ? ` · 裁决者: ${res.decided_by}` : ""
        }）`;
      },
      (err) => {
        setApprovalError(describeApprovalError(err));
      }
    );

  const inviteCountdown = invite ? formatCountdown(invite.expires_at_ms, nowMs) : null;
  const qr = useMemo(
    () => (invite && !inviteCountdown?.expired ? encodeQr(invite.qr_payload) : null),
    [invite, inviteCountdown?.expired]
  );

  const localOperators = (home?.devices ?? []).filter((d) => d.is_local_operator);
  const remoteDevices = (home?.devices ?? []).filter((d) => !d.is_local_operator);
  const loopbackOnly =
    home?.running === true &&
    (isLoopbackAddr(home.pairing_addr) || isLoopbackAddr(home.sync_addr));

  return (
    <div className="scroll-pane" data-panel="devices-pairing">
      <div className="pane-title">M2 本机 Home 服务（mTLS 1.3 + 配对）</div>
      {loadError && (
        <div className="host-alert host-warn m2-inline-alert" data-m2="status-error" role="alert">
          <strong>M2 Home 状态不可用</strong>
          <span>{loadError}</span>
        </div>
      )}

      <div className="sub-card" data-m2="home-card">
        <div className="kv-row">
          <span>服务状态</span>
          <span
            className={`host-chip ${home?.running ? "host-ok" : "host-warn"}`}
            data-m2="home-running"
          >
            {home?.running ? "运行中" : "已停止"}
          </span>
        </div>
        <div className="meta">
          Home: <span data-m2="home-id">{home?.home_id || "—"}</span> · epoch{" "}
          {home?.home_epoch ?? 0}
        </div>
        <div className="meta">
          策略代次 policy_generation:{" "}
          <strong data-m2="policy-generation">{home?.policy_generation ?? 0}</strong>
        </div>
        <div className="meta">
          配对地址: <span data-m2="pairing-addr">{home?.pairing_addr ?? "未监听"}</span>
        </div>
        <div className="meta">
          同步地址: <span data-m2="sync-addr">{home?.sync_addr ?? "未监听"}</span>
        </div>
        <div className="meta">
          证书指纹: <span data-m2="home-cert-fp">{home?.home_cert_fp ?? "—"}</span>
        </div>

        {loopbackOnly && (
          <div className="host-alert host-warn m2-inline-alert" data-m2="loopback-warn" role="alert">
            <span>
              当前仅监听回环地址；若需同一 Wi-Fi 手机扫码连接，请停止后配置本机 LAN 地址（如
              0.0.0.0 或局域网 IP）与固定端口。
            </span>
          </div>
        )}

        {!home?.running && (
          <details className="m2-advanced" open>
            <summary>局域网 (LAN) 绑定与端口配置（可选）</summary>
            <div className="form-row">
              <input
                data-m2-input="bind-host"
                aria-label="LAN 绑定主机"
                value={bindHost}
                onChange={(e) => setBindHost(e.target.value)}
                placeholder="留空自动探测 LAN IP，或填 0.0.0.0 / 192.168.x.x"
              />
            </div>
            <div className="form-row">
              <input
                data-m2-input="pairing-port"
                aria-label="配对端口"
                value={pairingPort}
                onChange={(e) => setPairingPort(e.target.value)}
                placeholder="配对端口（固定端口）"
              />
              <input
                data-m2-input="sync-port"
                aria-label="同步端口"
                value={syncPort}
                onChange={(e) => setSyncPort(e.target.value)}
                placeholder="同步端口（固定端口）"
              />
            </div>
          </details>
        )}

        <div className="bubble-actions">
          {!home?.running ? (
            <button
              className="primary"
              data-action="m2-home-start"
              disabled={busy}
              onClick={() => void startHome()}
            >
              启动 Home 服务
            </button>
          ) : (
            <button
              className="danger"
              data-action="m2-home-stop"
              disabled={busy}
              onClick={() => void stopHome()}
            >
              停止 Home 服务
            </button>
          )}
          <button
            data-action="m2-home-refresh"
            disabled={busy}
            onClick={() => void fetchStatus().catch(() => undefined)}
          >
            刷新
          </button>
        </div>
      </div>

      <div className="pane-title">单次配对邀请（最长 120 秒）</div>
      <div className="sub-card" data-m2="invite-card">
        <div className="bubble-actions">
          <button
            className="primary"
            data-action="m2-create-invite"
            disabled={busy || !home?.running}
            onClick={() => void createInvite()}
          >
            生成 2 分钟配对邀请
          </button>
          {invite && (
            <button
              data-action="m2-copy-qr"
              onClick={() => void copyText("配对 QR 载荷", invite.qr_payload)}
            >
              复制 QR 载荷
            </button>
          )}
        </div>
        {!home?.running && <div className="meta">请先启动本机 Home 服务再生成配对邀请。</div>}
        {invite && (
          <div className="m2-invite-box" data-m2="invite-active">
            <div className="kv-row">
              <span className="meta">邀请 ID: {invite.invite_id}</span>
              <span
                className={`host-chip ${inviteCountdown?.expired ? "host-error" : "host-ok"}`}
                data-m2="invite-countdown"
              >
                {inviteCountdown?.text}
              </span>
            </div>
            {qr ? (
              <div className="m2-qr-frame">
                <svg
                  data-m2="qr-svg"
                  data-qr-version={qr.version}
                  viewBox={`0 0 ${qr.viewBoxSize} ${qr.viewBoxSize}`}
                  width={168}
                  height={168}
                  shapeRendering="crispEdges"
                  role="img"
                  aria-label={`配对二维码 ${invite.invite_id}`}
                >
                  <rect width={qr.viewBoxSize} height={qr.viewBoxSize} fill="#ffffff" />
                  <path d={qr.svgPath} fill="#000000" />
                </svg>
              </div>
            ) : (
              <div className="host-alert host-warn m2-inline-alert" role="alert">
                {inviteCountdown?.expired
                  ? "此配对邀请已过期，请重新生成。"
                  : "载荷超出二维码容量，请直接复制下方 JSON 载荷。"}
              </div>
            )}
            <div className="meta">指纹: {invite.home_cert_fp ?? home?.home_cert_fp ?? "—"}</div>
            <div className="meta">
              配对: {invite.pairing_addr ?? home?.pairing_addr ?? "—"} · 同步:{" "}
              {invite.sync_addr ?? home?.sync_addr ?? "—"}
            </div>
            <pre className="mini-pre m2-qr-json" data-m2="qr-payload">
              {invite.qr_payload}
            </pre>
          </div>
        )}
      </div>

      <div className="pane-title">
        待核验配对 ({home?.pending_pairings.length ?? 0})
      </div>
      {(home?.pending_pairings.length ?? 0) === 0 ? (
        <div className="meta empty-hint">暂无待核验的新设备配对请求</div>
      ) : (
        home!.pending_pairings.map((p) => {
          const d = draftForPairing(p);
          const cd = formatCountdown(p.expires_at_ms, nowMs);
          const parsedSessions = parseSessionList(d.sessionsText);
          const needsAllConfirm = d.accessMode === "all" && !d.confirmAllSessions;
          return (
            <div key={p.pairing_id} className="sub-card" data-m2-pairing={p.pairing_id}>
              <div className="kv-row">
                <strong>{p.device_name}</strong>
                <span className={`host-chip ${cd.expired ? "host-error" : "host-pending"}`}>
                  {cd.text}
                </span>
              </div>
              <div className="meta">配对 ID: {p.pairing_id}</div>
              {p.device_cert_fp && <div className="meta">设备指纹: {p.device_cert_fp}</div>}

              <div className="host-alert host-pending m2-inline-alert" data-m2="short-code-box">
                <span>请核对手机端显示的 6 位短码：</span>
                <strong className="host-short-code" data-m2="short-code">
                  {p.short_code}
                </strong>
              </div>

              <div className="form-row">
                <input
                  data-m2-input="short-code"
                  aria-label="输入 6 位核对短码"
                  value={d.shortCode}
                  maxLength={32}
                  onChange={(e) => updatePairingDraft(p, { shortCode: e.target.value })}
                  placeholder="输入手机显示的 6 位短码"
                />
              </div>

              <div className="m2-role-grid">
                {ROLE_OPTIONS.map((opt) => (
                  <label key={opt.role} className="m2-role-check">
                    <input
                      type="checkbox"
                      data-m2-role={opt.role}
                      checked={d.roles.includes(opt.role)}
                      onChange={() => togglePairingRole(p, opt.role)}
                    />
                    <span>{opt.label}</span>
                  </label>
                ))}
              </div>

              <div className="m2-scope-box">
                <label className="m2-role-check">
                  <input
                    type="checkbox"
                    data-m2-access-mode="all"
                    checked={d.accessMode === "all"}
                    onChange={(e) =>
                      updatePairingDraft(p, {
                        accessMode: e.target.checked ? "all" : "only",
                        confirmAllSessions: false,
                      })
                    }
                  />
                  <span>开放全部会话 (mode: all)</span>
                </label>
                {d.accessMode === "all" ? (
                  <div className="host-alert host-warn m2-inline-alert" role="alert">
                    <label className="host-confirm">
                      <input
                        type="checkbox"
                        data-m2-confirm-all-sessions
                        checked={d.confirmAllSessions}
                        onChange={(e) =>
                          updatePairingDraft(p, { confirmAllSessions: e.target.checked })
                        }
                      />
                      <span>我确认授权该设备访问本工作区全部会话（含未来新建会话）</span>
                    </label>
                  </div>
                ) : (
                  <>
                    <div className="form-row">
                      <input
                        data-m2-input="allowed-sessions"
                        aria-label="仅限授权会话列表"
                        value={d.sessionsText}
                        onChange={(e) => updatePairingDraft(p, { sessionsText: e.target.value })}
                        placeholder="指定会话（逗号分隔，如 main；留空表示无会话权限）"
                      />
                    </div>
                    {parsedSessions.length === 0 && (
                      <div className="meta" data-m2="empty-sessions-note">
                        当前范围：无会话权限（空列表不会开放全部会话）
                      </div>
                    )}
                  </>
                )}
              </div>

              <div className="bubble-actions">
                <button
                  className="host-approve"
                  data-action="m2-approve-pairing"
                  disabled={
                    busy ||
                    cd.expired ||
                    !d.shortCode.trim() ||
                    d.roles.length === 0 ||
                    needsAllConfirm
                  }
                  onClick={() => void approvePairing(p)}
                >
                  核对短码并签发
                </button>
                <button
                  className="danger"
                  data-action="m2-reject-pairing"
                  disabled={busy}
                  onClick={() => void rejectPairing(p.pairing_id)}
                >
                  拒绝
                </button>
              </div>
            </div>
          );
        })
      )}

      {localOperators.length > 0 && (
        <>
          <div className="pane-title">本机主控 ({localOperators.length})</div>
          {localOperators.map((dev) => (
            <div
              key={dev.device_id}
              className="sub-card"
              data-m2-local-operator={dev.device_id}
            >
              <div className="kv-row">
                <strong>{dev.name}</strong>
                <span className="host-chip host-ok" data-m2="local-operator-badge">
                  本机主控（受保护）
                </span>
              </div>
              <div className="meta">ID: {dev.device_id} · 管理恢复路径不可在此撤销</div>
              <div className="perm-row">
                {dev.roles.map((r) => (
                  <span key={r} className="perm-pill">
                    {r}
                  </span>
                ))}
              </div>
              <div className="meta" data-m2="device-scope">
                会话范围: {describeSessionAccess(dev.session_access)}
              </div>
            </div>
          ))}
        </>
      )}

      <div className="pane-title">已配对远端设备 ({remoteDevices.length})</div>
      {remoteDevices.length === 0 ? (
        <div className="meta empty-hint">尚无已配对远端设备</div>
      ) : (
        remoteDevices.map((dev) => {
          const d = draftForDevice(dev);
          const dirty = deviceDrafts[dev.device_id] !== undefined;
          const confirming = confirmRevokeId === dev.device_id;
          const parsedSessions = parseSessionList(d.sessionsText);
          const needsAllConfirm = d.accessMode === "all" && !d.confirmAllSessions;
          return (
            <div key={dev.device_id} className="sub-card" data-m2-device={dev.device_id}>
              <div className="kv-row">
                <strong>{dev.name}</strong>
                <span
                  className={`host-chip ${
                    dev.revoked ? "host-error" : dev.connected ? "host-ok" : "host-warn"
                  }`}
                  data-m2="device-state"
                >
                  {dev.revoked ? "已撤销" : dev.connected ? "在线" : "离线"}
                </span>
              </div>
              <div className="meta">ID: {dev.device_id}</div>
              {dev.cert_fp && <div className="meta">指纹: {dev.cert_fp}</div>}
              <div className="perm-row">
                {dev.roles.map((r) => (
                  <span key={r} className="perm-pill">
                    {r}
                  </span>
                ))}
              </div>
              <div className="meta" data-m2="device-scope">
                会话范围: {describeSessionAccess(dev.session_access)}
              </div>

              {!dev.revoked && (
                <>
                  <div className="m2-scope-box">
                    <label className="m2-role-check">
                      <input
                        type="checkbox"
                        data-m2-device-access-mode="all"
                        checked={d.accessMode === "all"}
                        onChange={(e) =>
                          updateDeviceDraft(dev, {
                            accessMode: e.target.checked ? "all" : "only",
                            confirmAllSessions: false,
                          })
                        }
                      />
                      <span>全部会话 (all)</span>
                    </label>
                    {d.accessMode === "all" ? (
                      <div className="host-alert host-warn m2-inline-alert" role="alert">
                        <label className="host-confirm">
                          <input
                            type="checkbox"
                            data-m2-confirm-all-sessions
                            checked={d.confirmAllSessions}
                            onChange={(e) =>
                              updateDeviceDraft(dev, { confirmAllSessions: e.target.checked })
                            }
                          />
                          <span>确认开放本工作区全部会话</span>
                        </label>
                      </div>
                    ) : (
                      <>
                        <div className="form-row">
                          <input
                            data-m2-input="device-sessions"
                            aria-label={`设备 ${dev.device_id} 会话权限`}
                            value={d.sessionsText}
                            onChange={(e) =>
                              updateDeviceDraft(dev, { sessionsText: e.target.value })
                            }
                            placeholder="指定会话（留空表示无会话权限）"
                          />
                        </div>
                        {parsedSessions.length === 0 && (
                          <div className="meta" data-m2="empty-sessions-note">
                            保存后将为「无会话权限」（不会开放全部会话）
                          </div>
                        )}
                      </>
                    )}
                    <div className="bubble-actions">
                      <button
                        data-action="m2-save-sessions"
                        disabled={busy || !dirty || needsAllConfirm}
                        onClick={() => void saveDeviceSessions(dev)}
                      >
                        保存会话权限
                      </button>
                    </div>
                  </div>

                  {confirming ? (
                    <div
                      className="host-alert host-error m2-inline-alert"
                      data-host="m2-revoke-confirm"
                      role="alert"
                    >
                      <strong>确认撤销设备 {dev.name}？</strong>
                      <span>
                        撤销将立即递增 policy_generation 并断开该设备的活跃 mTLS 连接，且不可恢复。
                      </span>
                      <div className="host-actions">
                        <button
                          className="danger"
                          data-action="m2-confirm-revoke"
                          disabled={busy}
                          onClick={() => void revokeDevice(dev.device_id)}
                        >
                          确认撤销设备
                        </button>
                        <button
                          className="host-secondary"
                          onClick={() => setConfirmRevokeId(null)}
                        >
                          取消
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="bubble-actions">
                      <button
                        className="danger"
                        data-action="m2-revoke-device"
                        disabled={busy}
                        onClick={() => setConfirmRevokeId(dev.device_id)}
                      >
                        撤销设备
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>
          );
        })
      )}

      <div className="pane-title">
        待处理在线审批 ({home?.pending_approvals.length ?? 0})
      </div>
      <div className="bubble-actions" style={{ marginBottom: 8 }}>
        <button
          data-action="m2-create-test-approval"
          disabled={busy || !home?.running}
          onClick={() => void createTestApproval()}
        >
          创建测试审批
        </button>
      </div>

      {approvalError && (
        <div
          className="host-alert host-error m2-inline-alert"
          data-m2="approval-error"
          role="alert"
        >
          <strong>在线审批冲突或失败</strong>
          <span>{approvalError}</span>
          <button className="host-secondary" onClick={() => setApprovalError(null)}>
            关闭提示
          </button>
        </div>
      )}

      {(home?.pending_approvals.length ?? 0) === 0 ? (
        <div className="meta empty-hint">暂无待处理的在线审批动作</div>
      ) : (
        home!.pending_approvals.map((a) => {
          const cd = formatCountdown(a.expires_at_ms, nowMs);
          return (
            <div
              key={a.approval_id}
              className="host-alert host-pending m2-approval-card"
              data-m2-approval={a.approval_id}
              role="alert"
            >
              <div className="host-approval-head">
                <strong>{a.title}</strong>
                <span className={`host-chip ${cd.expired ? "host-error" : "host-pending"}`}>
                  {cd.text}
                </span>
              </div>
              <dl className="host-binding m2-binding">
                <dt>审批 ID</dt>
                <dd>{a.approval_id}</dd>
                <dt>动作</dt>
                <dd>{a.action_id}</dd>
                <dt>策略代次</dt>
                <dd>g{a.policy_generation}</dd>
                <dt>参数摘要</dt>
                <dd>{a.params_digest_hex || "无"}</dd>
              </dl>
              {a.summary && <div className="m2-approval-summary">{a.summary}</div>}
              {a.diff_preview && <pre className="host-pre">{a.diff_preview}</pre>}
              <div className="host-actions">
                <button
                  className="host-approve"
                  data-action="m2-approval-approve"
                  disabled={busy || cd.expired || !a.params_digest_hex}
                  onClick={() => void decideApproval(a, "approve")}
                >
                  在线批准
                </button>
                <button
                  className="danger"
                  data-action="m2-approval-deny"
                  disabled={busy || cd.expired || !a.params_digest_hex}
                  onClick={() => void decideApproval(a, "deny")}
                >
                  在线拒绝
                </button>
              </div>
            </div>
          );
        })
      )}

      {(home?.decided_approvals.length ?? 0) > 0 && (
        <>
          <div className="pane-title">已处理审批 ({home!.decided_approvals.length})</div>
          {home!.decided_approvals.map((a) => {
            const st = describeApprovalStatus(a.status);
            return (
              <div
                key={a.approval_id}
                className="sub-card"
                data-m2-decided-approval={a.approval_id}
                data-m2-approval-status={a.status}
              >
                <div className="kv-row">
                  <strong>{a.title}</strong>
                  <span className={`host-chip ${st.chipClass}`} data-m2="decided-status">
                    {st.label}
                  </span>
                </div>
                <div className="meta">
                  ID: {a.approval_id} · 动作: {a.action_id}
                </div>
                <div className="meta" data-m2="decided-by">
                  裁决者: {a.decided_by ?? "未记录"} · 终态: {a.status}
                </div>
              </div>
            );
          })}
        </>
      )}
    </div>
  );
}

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type {
  M2ApprovalVerdict,
  M2Device,
  M2DeviceRole,
  M2HomeStatus,
  M2PendingApproval,
  M2PendingPairing,
  M2SessionAccess,
  V2Project,
  V2Session,
} from "../shared/types";
import {
  describeChoice,
  groupConversations,
  type AccessDraft,
  type ConversationGroup,
} from "./deviceChoice";
import { errorText } from "./errors";
import { Confirm, Notice, Row, Section, Switch } from "./settingsUi";

const POLL_MS = 2_000;

const ROLE_OPTIONS: readonly { role: M2DeviceRole; label: string }[] = [
  { role: "read", label: "查看对话" },
  { role: "submit", label: "发送消息" },
  { role: "approve", label: "批准操作" },
  { role: "execute", label: "执行任务" },
  { role: "manage", label: "管理设备" },
];

const roleLabel = (role: M2DeviceRole) => ROLE_OPTIONS.find((o) => o.role === role)?.label ?? role;

interface PairingDraft extends AccessDraft {
  shortCode: string;
  roles: M2DeviceRole[];
}

function timeLeft(expiresAtMs: number | null, nowMs: number): { text: string; expired: boolean } {
  if (expiresAtMs === null) return { text: "", expired: false };
  const rem = Math.ceil((expiresAtMs - nowMs) / 1000);
  if (rem <= 0) return { text: "已过期", expired: true };
  const mins = Math.floor(rem / 60);
  return {
    text: mins > 0 ? `剩余 ${mins} 分 ${rem % 60} 秒` : `剩余 ${rem} 秒`,
    expired: false,
  };
}

const toAccess = (d: AccessDraft): M2SessionAccess =>
  d.all ? { mode: "all" } : { mode: "only", sessions: d.sessions };

function isLoopbackAddr(addr: string | null): boolean {
  if (!addr) return false;
  return /^(127\.|localhost:|\[::1\]:)/i.test(addr.trim());
}

/** What went wrong with a decision, in words; the original error is shown next to it. */
function describeApprovalError(raw: string): string {
  if (/VERSION_CONFLICT|APPROVAL_CONFLICT|ALREADY_DECIDED|STALE/i.test(raw)) {
    return "这个操作已经在其他设备上处理过了";
  }
  if (/POLICY_GENERATION|PERMISSIONS CHANGED/i.test(raw)) {
    return "设备权限刚刚变过，请重新核对后再处理";
  }
  if (/DIGEST|DIFFERS FROM WHAT WAS SHOWN/i.test(raw)) {
    return "操作内容与显示的不一致，没有执行";
  }
  if (/EXPIRED/i.test(raw)) return "这个操作已经过期，没有执行";
  return "处理失败，请重试";
}

/** Stays in view next to the decision, whatever part of a long form is. */
function Decision({
  name,
  roles,
  choice,
  children,
}: {
  name: string;
  roles: M2DeviceRole[];
  choice: string;
  children: ReactNode;
}) {
  return (
    <div className="set-decision" data-m2="decision">
      <div className="set-decision-text">
        <strong data-m2="decision-device">{name}</strong>
        <span data-m2="decision-roles">
          {roles.length > 0
            ? `可以${ROLE_OPTIONS.filter((o) => roles.includes(o.role))
                .map((o) => o.label)
                .join("、")}`
            : "没有选择权限"}
        </span>
        <span data-m2="decision-access">{choice}</span>
      </div>
      <div className="set-actions">{children}</div>
    </div>
  );
}

/** Which conversations a device may see. All of them, future ones included, is confirmed apart. */
function AccessEditor({
  name,
  draft,
  groups,
  onChange,
}: {
  name: string;
  draft: AccessDraft;
  groups: ConversationGroup[];
  onChange: (patch: Partial<AccessDraft>) => void;
}) {
  return (
    <div className="set-field" data-m2="access-editor">
      <span>可以访问的对话</span>
      <div className="set-options" role="radiogroup" aria-label={`${name} 可以访问的对话`}>
        <label className="set-check">
          <input
            type="radio"
            data-m2-access-mode="only"
            checked={!draft.all}
            onChange={() => onChange({ all: false, confirmAll: false })}
          />
          <span>指定对话</span>
        </label>
        <label className="set-check">
          <input
            type="radio"
            data-m2-access-mode="all"
            checked={draft.all}
            onChange={() => onChange({ all: true, confirmAll: false })}
          />
          <span>全部对话</span>
        </label>
      </div>
      {draft.all ? (
        <label className="set-check">
          <input
            type="checkbox"
            data-m2-confirm-all-sessions
            checked={draft.confirmAll}
            onChange={(e) => onChange({ confirmAll: e.target.checked })}
          />
          <span>允许 {name} 访问全部对话，包括以后新建的对话</span>
        </label>
      ) : (
        <>
          <div className="set-list">
            {groups.map((g) => {
              const chosen = g.items.filter((i) => draft.sessions.includes(i.id)).length;
              return (
                <div key={g.id} role="group" aria-label={g.name} data-m2-project={g.id}>
                  <div className="set-list-head">
                    <span>{g.name}</span>
                    {chosen > 0 && <span>已选 {chosen} 个</span>}
                  </div>
                  {g.items.map(({ id, label }) => (
                    <label key={id} className="set-check">
                      <input
                        type="checkbox"
                        data-m2-session={id}
                        checked={draft.sessions.includes(id)}
                        onChange={(e) =>
                          onChange({
                            sessions: e.target.checked
                              ? [...draft.sessions, id]
                              : draft.sessions.filter((s) => s !== id),
                          })
                        }
                      />
                      <span>{label}</span>
                    </label>
                  ))}
                </div>
              );
            })}
          </div>
          {draft.sessions.length === 0 && (
            <div className="set-note" data-tone="warn" data-m2="empty-sessions-note">
              没有选择对话，{name} 将看不到任何对话
            </div>
          )}
        </>
      )}
    </div>
  );
}

/** What the page around this one knows about the same devices from the account. */
export interface DeviceDirectory {
  /** The way to remove a device everywhere, or null if it is only known here. */
  removal: (deviceId: string) => { button: ReactNode; confirm: ReactNode; warning: ReactNode } | null;
  /** The devices that are not among `shown`; this computer only if `withSelf`. */
  others: (
    shown: ReadonlySet<string>,
    paired: ReadonlySet<string>,
    withSelf: boolean
  ) => ReactNode[];
  /** Below the list. */
  after?: ReactNode;
}

export function DevicesPairingPanel({
  manageable = true,
  directory,
  children,
  onStatus,
  onBadgeCount,
}: {
  /** False while the conversations are kept on another device, which then decides who may in. */
  manageable?: boolean;
  directory?: DeviceDirectory;
  /** Shown between the requests and the list: the way to add a device. */
  children?: ReactNode;
  onStatus: (text: string) => void;
  onBadgeCount?: (count: number) => void;
}) {
  const [home, setHome] = useState<M2HomeStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [sessions, setSessions] = useState<V2Session[]>([]);
  const [projects, setProjects] = useState<V2Project[]>([]);

  // Per-pairing approval inputs
  const [pairingDrafts, setPairingDrafts] = useState<Record<string, PairingDraft>>({});
  // The one device whose access is being changed, and the one about to be removed
  const [editing, setEditing] = useState<{ deviceId: string; draft: AccessDraft } | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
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
    if (!manageable) {
      onBadgeCount?.(0);
      return;
    }
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      try {
        await fetchStatus();
      } catch {
        // Shown inline via `loadError`.
      }
      if (!stopped) timer = window.setTimeout(tick, POLL_MS);
    };
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [fetchStatus, manageable, onBadgeCount]);

  const pairings = home?.pending_pairings ?? [];
  const approvals = home?.pending_approvals ?? [];

  // Titles for the choice of conversations.
  const choosing = pairings.length > 0 || editing !== null;
  useEffect(() => {
    if (!choosing) return;
    let stale = false;
    window.wovra.v2ListSessions().then(
      (r) => {
        if (!stale) setSessions(r.sessions);
      },
      () => undefined // what is already allowed stays listed
    );
    window.wovra.v2ListProjects().then(
      (r) => {
        if (!stale) setProjects(r.projects);
      },
      () => undefined // the conversations stay grouped, under a general name
    );
    return () => {
      stale = true;
    };
  }, [choosing]);

  // 1-second clock for the countdowns.
  const hasCountdown = [...pairings, ...approvals].some((p) => p.expires_at_ms !== null);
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
      if (!onError) onStatus(`${label}失败: ${errorText(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const startHome = () =>
    runAction("允许设备连接", async () => {
      setHome(await window.wovra.m2HomeStart({}));
      return "其他设备现在可以连接";
    });

  const stopHome = () =>
    runAction("停止设备连接", async () => {
      setHome(await window.wovra.m2HomeStop());
      return "其他设备已断开";
    });

  const draftForPairing = (p: M2PendingPairing): PairingDraft =>
    pairingDrafts[p.pairing_id] ?? {
      shortCode: "",
      roles: p.requested_roles.length > 0 ? [...p.requested_roles] : ["read", "submit"],
      all: false,
      sessions: ["main"],
      confirmAll: false,
    };

  const updatePairingDraft = (p: M2PendingPairing, patch: Partial<PairingDraft>) => {
    setPairingDrafts((prev) => ({
      ...prev,
      [p.pairing_id]: { ...draftForPairing(p), ...prev[p.pairing_id], ...patch },
    }));
  };

  const togglePairingRole = (p: M2PendingPairing, role: M2DeviceRole) => {
    const cur = draftForPairing(p);
    updatePairingDraft(p, {
      roles: cur.roles.includes(role) ? cur.roles.filter((r) => r !== role) : [...cur.roles, role],
    });
  };

  const approvePairing = (p: M2PendingPairing) =>
    runAction("配对", async () => {
      const d = draftForPairing(p);
      const code = d.shortCode.trim();
      if (!code) throw new Error("请输入设备上显示的验证码");
      if (d.roles.length === 0) throw new Error("请至少选择一项权限");
      if (d.all && !d.confirmAll) throw new Error("请先确认开放全部对话");
      await window.wovra.m2ApprovePairing({
        pairing_id: p.pairing_id,
        short_code: code,
        roles: d.roles,
        session_access: toAccess(d),
      });
      setPairingDrafts((prev) => {
        const copy = { ...prev };
        delete copy[p.pairing_id];
        return copy;
      });
      return `已配对 ${p.device_name}`;
    });

  const rejectPairing = (p: M2PendingPairing) =>
    runAction("拒绝配对", async () => {
      await window.wovra.m2RejectPairing(p.pairing_id);
      return `已拒绝 ${p.device_name}`;
    });

  const revokeDevice = (dev: M2Device) =>
    runAction("移除设备", async () => {
      await window.wovra.m2RevokeDevice(dev.device_id);
      setConfirmRevokeId(null);
      return `已移除 ${dev.name}`;
    });

  const editAccess = (dev: M2Device) =>
    setEditing({
      deviceId: dev.device_id,
      draft: {
        all: dev.session_access.mode === "all",
        sessions: dev.session_access.mode === "only" ? [...dev.session_access.sessions] : [],
        confirmAll: dev.session_access.mode === "all",
      },
    });

  const saveAccess = (dev: M2Device, draft: AccessDraft) =>
    runAction("保存权限", async () => {
      if (draft.all && !draft.confirmAll) throw new Error("请先确认开放全部对话");
      await window.wovra.m2SetDeviceSessions(dev.device_id, toAccess(draft));
      setEditing(null);
      return `已更新 ${dev.name} 的权限`;
    });

  const decideApproval = (a: M2PendingApproval, verdict: M2ApprovalVerdict) =>
    runAction(
      verdict === "approve" ? "批准" : "拒绝",
      async () => {
        setApprovalError(null);
        await window.wovra.m2DecideApproval({
          approval_id: a.approval_id,
          action_id: a.action_id,
          params_digest_hex: a.params_digest_hex,
          policy_generation: a.policy_generation,
          verdict,
        });
        return `已${verdict === "approve" ? "批准" : "拒绝"}「${a.title}」`;
      },
      (err) => setApprovalError(errorText(err))
    );

  // What a device was once allowed stays listed when it is unticked, or it could not come back.
  const groupsFor = (draft: AccessDraft, listed: string[]) =>
    groupConversations(sessions, projects, [...new Set([...listed, ...draft.sessions])]);

  const describeAccess = (access: M2SessionAccess) =>
    access.mode === "all"
      ? "全部对话"
      : access.sessions.length === 0
        ? "没有可访问的对话"
        : `${access.sessions.length} 个对话`;

  const localOperators = (home?.devices ?? []).filter((d) => d.is_local_operator);
  const paired = (home?.devices ?? []).filter((d) => !d.is_local_operator && !d.revoked);
  const shown = new Set((home?.devices ?? []).map((d) => d.device_id));
  const others = directory?.others(shown, new Set(paired.map((d) => d.device_id)), localOperators.length === 0) ?? [];
  const loopbackOnly =
    home?.running === true &&
    (isLoopbackAddr(home.pairing_addr) || isLoopbackAddr(home.sync_addr));

  return (
    <div className="set" data-panel="devices-pairing">
      {loadError && manageable && (
        <Notice data-m2="status-error" detail={loadError}>
          无法读取已配对的设备，正在重试
        </Notice>
      )}

      {pairings.length > 0 && (
        <Section title="配对请求">
          {pairings.map((p) => {
            const d = draftForPairing(p);
            const left = timeLeft(p.expires_at_ms, nowMs);
            const groups = groupsFor(d, ["main"]);
            return (
              <Row
                key={p.pairing_id}
                label={p.device_name}
                note={left.text}
                data-m2-pairing={p.pairing_id}
                below={
                  <div className="set-form">
                    <label className="set-field">
                      <span>输入设备上显示的验证码</span>
                      <input
                        data-m2-input="short-code"
                        inputMode="numeric"
                        autoComplete="off"
                        value={d.shortCode}
                        maxLength={32}
                        onChange={(e) => updatePairingDraft(p, { shortCode: e.target.value })}
                      />
                    </label>
                    <div className="set-field" role="group" aria-label="允许这台设备">
                      <span>允许这台设备</span>
                      <div className="set-options">
                        {ROLE_OPTIONS.map((opt) => (
                          <label key={opt.role} className="set-check">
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
                    </div>
                    <AccessEditor
                      name={p.device_name}
                      draft={d}
                      groups={groups}
                      onChange={(patch) => updatePairingDraft(p, patch)}
                    />
                    <Decision
                      name={p.device_name}
                      roles={d.roles}
                      choice={describeChoice(d, groups)}
                    >
                      <button
                        type="button"
                        className="set-btn"
                        data-action="m2-reject-pairing"
                        disabled={busy}
                        onClick={() => void rejectPairing(p)}
                      >
                        拒绝
                      </button>
                      <button
                        type="button"
                        className="set-btn"
                        data-kind="primary"
                        data-action="m2-approve-pairing"
                        disabled={
                          busy ||
                          left.expired ||
                          !d.shortCode.trim() ||
                          d.roles.length === 0 ||
                          (d.all && !d.confirmAll)
                        }
                        onClick={() => void approvePairing(p)}
                      >
                        允许配对
                      </button>
                    </Decision>
                  </div>
                }
              >
                <strong className="set-code" data-m2="short-code" aria-label="验证码">
                  {p.short_code}
                </strong>
              </Row>
            );
          })}
        </Section>
      )}

      {approvalError && (
        <Notice
          tone="error"
          data-m2="approval-error"
          detail={approvalError}
          actions={
            <button type="button" className="set-btn" onClick={() => setApprovalError(null)}>
              知道了
            </button>
          }
        >
          {describeApprovalError(approvalError)}
        </Notice>
      )}
      {approvals.length > 0 && (
        <Section title="待批准的操作">
          {approvals.map((a) => {
            const left = timeLeft(a.expires_at_ms, nowMs);
            const closed = busy || left.expired || !a.params_digest_hex;
            return (
              <Row
                key={a.approval_id}
                label={a.title}
                note={left.text}
                role="alert"
                data-m2-approval={a.approval_id}
                below={
                  <>
                    {a.summary && <p className="set-text">{a.summary}</p>}
                    {a.diff_preview && <pre>{a.diff_preview}</pre>}
                  </>
                }
              >
                <button
                  type="button"
                  className="set-btn"
                  data-action="m2-approval-deny"
                  disabled={closed}
                  onClick={() => void decideApproval(a, "deny")}
                >
                  拒绝
                </button>
                <button
                  type="button"
                  className="set-btn"
                  data-action="m2-approval-approve"
                  disabled={closed}
                  onClick={() => void decideApproval(a, "approve")}
                >
                  批准
                </button>
              </Row>
            );
          })}
        </Section>
      )}

      {manageable && (
        <Section>
          <Row
            label="允许其他设备连接"
            note={
              loopbackOnly ? (
                <span data-m2="loopback-warn">这台电脑没有连上网络，联网后请重新打开</span>
              ) : undefined
            }
            tone="warn"
            data-m2="home-running"
            data-running={home?.running === true}
          >
            <Switch
              label="允许其他设备连接"
              checked={home?.running === true}
              disabled={busy || home === null}
              data-action={home?.running ? "m2-home-stop" : "m2-home-start"}
              onChange={(on) => void (on ? startHome() : stopHome())}
            />
          </Row>
          {children}
        </Section>
      )}

      {(manageable || paired.length > 0) && (
        <Section title="已配对的设备">
          {localOperators.map((dev) => (
            <Row
              key={dev.device_id}
              label="这台电脑"
              data-m2-local-operator={dev.device_id}
            />
          ))}
          {paired.map((dev) => {
            const everywhere = directory?.removal(dev.device_id) ?? null;
            const draft = editing?.deviceId === dev.device_id ? editing.draft : null;
            const groups = draft
              ? groupsFor(
                  draft,
                  dev.session_access.mode === "only" ? dev.session_access.sessions : []
                )
              : [];
            const confirming = confirmRevokeId === dev.device_id;
            return (
              <Row
                key={dev.device_id}
                label={
                  <>
                    {dev.name}
                    <span className="set-tag" data-m2="device-state">
                      {dev.connected ? "在线" : "离线"}
                    </span>
                  </>
                }
                note={
                  <span data-m2="device-scope">
                    {[dev.roles.map(roleLabel).join("、"), describeAccess(dev.session_access)]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                }
                data-m2-device={dev.device_id}
                below={
                  <>
                    {everywhere?.warning}
                    {draft && (
                      <div className="set-form">
                        <AccessEditor
                          name={dev.name}
                          draft={draft}
                          groups={groups}
                          onChange={(patch) =>
                            setEditing({ deviceId: dev.device_id, draft: { ...draft, ...patch } })
                          }
                        />
                        <Decision
                          name={dev.name}
                          roles={dev.roles}
                          choice={describeChoice(draft, groups)}
                        >
                          <button type="button" className="set-btn" onClick={() => setEditing(null)}>
                            取消
                          </button>
                          <button
                            type="button"
                            className="set-btn"
                            data-kind="primary"
                            data-action="m2-save-sessions"
                            disabled={busy || (draft.all && !draft.confirmAll)}
                            onClick={() => void saveAccess(dev, draft)}
                          >
                            保存
                          </button>
                        </Decision>
                      </div>
                    )}
                    {everywhere?.confirm}
                    {!everywhere && confirming && (
                      <Confirm
                        data-host="m2-revoke-confirm"
                        onCancel={() => setConfirmRevokeId(null)}
                        action={
                          <button
                            type="button"
                            className="set-btn"
                            data-kind="danger"
                            data-action="m2-confirm-revoke"
                            disabled={busy}
                            onClick={() => void revokeDevice(dev)}
                          >
                            移除
                          </button>
                        }
                      >
                        移除 {dev.name}？它会立即断开，再次使用需要重新配对。
                      </Confirm>
                    )}
                  </>
                }
              >
                {!draft && (
                  <button
                    type="button"
                    className="set-btn"
                    data-action="m2-edit-access"
                    disabled={busy}
                    onClick={() => editAccess(dev)}
                  >
                    对话权限
                  </button>
                )}
                {everywhere
                  ? everywhere.button
                  : !confirming && (
                      <button
                        type="button"
                        className="set-btn"
                        data-action="m2-revoke-device"
                        disabled={busy}
                        onClick={() => setConfirmRevokeId(dev.device_id)}
                      >
                        移除
                      </button>
                    )}
              </Row>
            );
          })}
          {localOperators.length + paired.length === 0 && (
            <div className="set-empty">还没有配对的设备</div>
          )}
        </Section>
      )}
      {/* Known to the account, which says nothing about who may read the conversations here. */}
      {(others.length > 0 || directory?.after) && (
        <Section title={manageable ? "账号中的其他设备" : "账号中的设备"}>
          {others}
          {directory?.after}
        </Section>
      )}
    </div>
  );
}

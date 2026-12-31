import { useEffect, useRef, useState } from "react";
import type { V2ProviderId, V2ProviderQuota, V2ProviderStatus } from "../shared/types";
import { errorText } from "./errors";
import { Row, Section } from "./settingsUi";

const LOGIN_ERRORS: Record<string, string> = {
  ERR_LOGIN_FAILED: "登录没有完成，请重试",
  ERR_LOGIN_TIMEOUT: "等待授权超时，请重试",
  ERR_LOGIN_NOT_CONFIRMED: "登录没有生效，请重试",
  ERR_LOGIN_START_FAILED: "无法开始登录，请重试",
};

const PROVIDER_ORDER: V2ProviderId[] = ["claude", "codex", "antigravity"];

const PROVIDER_NAMES: Record<V2ProviderId, string> = {
  claude: "Claude",
  codex: "Codex",
  antigravity: "Antigravity",
};

/** Reasons that asking once more can change. */
const WORTH_ASKING = new Set(["not_queried", "account_changed", "expired"]);

const WINDOW_NAMES: Record<string, string> = { "5h": "5 小时", weekly: "每周" };

function quotaLines(quota: V2ProviderQuota) {
  const groups = new Map<string, { id: string; name: string; left: number }[]>();
  for (const b of quota.buckets) {
    if (b.remaining_fraction === null) continue;
    const left = Math.max(0, Math.min(100, Math.round(b.remaining_fraction * 100)));
    const lines = groups.get(b.group) ?? [];
    lines.push({ id: b.id, name: WINDOW_NAMES[b.window ?? ""] ?? b.name, left });
    groups.set(b.group, lines);
  }
  return [...groups];
}

export function AccountsProvidersPanel({
  providers,
  onReload,
  onProviders,
  onStatus,
}: {
  providers: V2ProviderStatus[];
  onReload: () => Promise<void>;
  /** Puts what a call returned on screen, without waiting for the next reload. */
  onProviders: (changed: V2ProviderStatus[]) => void;
  onStatus: (text: string) => void;
}) {
  const [busyProvider, setBusyProvider] = useState<string | null>(null);
  const [refreshingQuota, setRefreshingQuota] = useState(false);
  const [confirmLogout, setConfirmLogout] = useState<V2ProviderId | null>(null);

  /** The device code of a sign-in, shown next to it. */
  const [userCodes, setUserCodes] = useState<Record<string, string>>({});

  const refreshQuota = async () => {
    setRefreshingQuota(true);
    try {
      const { providers: fresh } = await window.wovra.v2ProviderRefreshQuota();
      onProviders(fresh);
    } catch (err) {
      onStatus(`查询额度失败: ${errorText(err)}`);
    } finally {
      setRefreshingQuota(false);
    }
  };

  useEffect(() => {
    if (providers.length === 0) void onReload();
  }, [providers.length, onReload]);

  // Nobody should have to ask for a number that is what this page is for.
  const asked = useRef(false);
  const unasked = providers.some(
    (p) => p.authenticated && !p.auth_in_progress && WORTH_ASKING.has(p.quota_reason ?? "")
  );
  useEffect(() => {
    if (!unasked || asked.current) return;
    asked.current = true;
    void refreshQuota();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [unasked]);

  const act = async (provider: V2ProviderId, label: string, action: () => Promise<string>) => {
    setBusyProvider(provider);
    try {
      onStatus(await action());
    } catch (err) {
      onStatus(`${label}失败: ${errorText(err)}`);
      await onReload();
    } finally {
      setBusyProvider(null);
    }
  };

  const startLogin = (provider: V2ProviderId) =>
    act(provider, "登录", async () => {
      const { provider: status } = await window.wovra.v2ProviderLoginStart(provider, false);
      onProviders([status]);
      return `请在浏览器中登录 ${PROVIDER_NAMES[status.provider]}`;
    });

  const openLoginPage = (provider: V2ProviderId, attemptId: string) =>
    act(provider, "打开登录页面", async () => {
      const page = await window.wovra.v2ProviderLoginOpen(provider, attemptId);
      if (page.user_code) setUserCodes((prev) => ({ ...prev, [attemptId]: page.user_code! }));
      return page.opened ? "已在浏览器中打开登录页面" : "登录页面还没有准备好，请稍后再试";
    });

  const cancelLogin = (provider: V2ProviderId, attemptId: string | null) =>
    act(provider, "取消登录", async () => {
      const res = await window.wovra.v2ProviderLoginCancel(provider, attemptId ?? undefined);
      onProviders([res.provider]);
      return res.cancelled ? "已取消登录" : "这次登录已经结束";
    });

  const logout = (provider: V2ProviderId) =>
    act(provider, "退出登录", async () => {
      setConfirmLogout(null);
      const { provider: status } = await window.wovra.v2ProviderLogout(provider);
      onProviders([status]);
      return `已退出 ${PROVIDER_NAMES[status.provider]}`;
    });

  const note = (p: V2ProviderStatus) => {
    if (!p.installed) return "未安装";
    if (p.auth_in_progress) {
      const code = p.login_attempt_id ? userCodes[p.login_attempt_id] : undefined;
      return code ? `等待浏览器授权，设备码 ${code}` : "等待浏览器授权";
    }
    if (!p.authenticated) {
      return p.login_state === "failed"
        ? (LOGIN_ERRORS[p.login_error ?? ""] ?? "登录没有完成，请重试")
        : "未登录";
    }
    return [p.account_label ?? "已登录", p.plan_tier?.replace(/^Google Antigravity /, "").replace(/ ?Subscription$/, "")].filter(Boolean).join(" · ");
  };

  const rows = [...providers].sort(
    (a, b) => PROVIDER_ORDER.indexOf(a.provider) - PROVIDER_ORDER.indexOf(b.provider)
  );

  return (
    <div className="set" data-panel="v2-accounts">
      <Section
        action={
          providers.some((p) => p.authenticated) && (
            <button
              type="button"
              className="set-btn"
              data-kind="plain"
              data-action="refresh-quota"
              disabled={refreshingQuota}
              onClick={() => void refreshQuota()}
            >
              {refreshingQuota ? "正在刷新…" : "刷新额度"}
            </button>
          )
        }
      >
        {rows.length === 0 && <div className="set-empty">正在加载…</div>}
        {rows.map((p) => {
          const busy = busyProvider === p.provider;
          const failed = p.login_state === "failed" && !p.authenticated && !p.auth_in_progress;
          return (
            <Row
              key={p.provider}
              label={PROVIDER_NAMES[p.provider]}
              note={note(p)}
              tone={failed ? "warn" : undefined}
              data-provider={p.provider}
              data-login-state={p.login_state}
              data-quota-status={p.quota_status}
              below={
                <>
                  {p.authenticated && p.quota_status === "unknown" && (
                    <div className="set-note" data-quota-reason={p.quota_reason ?? ""}>
                      额度未知
                    </div>
                  )}
                  {p.authenticated &&
                    p.quota_status === "known" &&
                    p.quota &&
                    quotaLines(p.quota).map(([group, lines]) => (
                      <div key={group} className="set-note">
                        {group}
                        {lines.map((l) => (
                          <span key={l.id}>
                            {" · "}
                            {l.name}剩余 {l.left < 20 ? <em>{l.left}%</em> : `${l.left}%`}
                          </span>
                        ))}
                      </div>
                    ))}
                  {confirmLogout === p.provider && (
                    <div className="set-confirm" role="alert">
                      <span>退出后，这台电脑上的 {PROVIDER_NAMES[p.provider]} 也会退出登录。</span>
                      <div className="set-actions">
                        <button
                          type="button"
                          className="set-btn"
                          onClick={() => setConfirmLogout(null)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="set-btn"
                          data-kind="danger"
                          data-action="confirm-logout"
                          disabled={busy}
                          onClick={() => void logout(p.provider)}
                        >
                          退出登录
                        </button>
                      </div>
                    </div>
                  )}
                </>
              }
            >
              {p.installed && !p.auth_in_progress && !p.authenticated && (
                <button
                  type="button"
                  className="set-btn"
                  disabled={busy}
                  data-action="login-start"
                  onClick={() => void startLogin(p.provider)}
                >
                  登录
                </button>
              )}
              {p.auth_in_progress && p.login_page_ready && p.login_attempt_id && (
                <button
                  type="button"
                  className="set-btn"
                  disabled={busy}
                  data-action="login-open"
                  onClick={() => void openLoginPage(p.provider, p.login_attempt_id!)}
                >
                  打开登录页面
                </button>
              )}
              {p.installed && p.auth_in_progress && (
                <button
                  type="button"
                  className="set-btn"
                  data-kind="plain"
                  disabled={busy}
                  data-action="login-cancel"
                  onClick={() => void cancelLogin(p.provider, p.login_attempt_id)}
                >
                  取消
                </button>
              )}
              {p.installed &&
                p.authenticated &&
                !p.auth_in_progress &&
                confirmLogout !== p.provider && (
                  <button
                    type="button"
                    className="set-btn"
                    data-action="logout"
                    disabled={busy}
                    onClick={() => setConfirmLogout(p.provider)}
                  >
                    退出登录
                  </button>
                )}
            </Row>
          );
        })}
      </Section>
    </div>
  );
}

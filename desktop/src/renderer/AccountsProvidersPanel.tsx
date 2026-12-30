import { useEffect, useRef, useState } from "react";
import type {
  V2EffortLevel,
  V2HarnessId,
  V2ModelAlias,
  V2PresenceStatus,
  V2ProviderId,
  V2ProviderStatus,
} from "../shared/types";
import { errorText } from "./errors";
import { describeResolution } from "./runtime";
import "./panels.css";

const HARNESS_OPTIONS: { id: V2HarnessId; label: string }[] = [
  { id: "antigravity", label: "Antigravity" },
  { id: "codex", label: "Codex" },
  { id: "claude", label: "Claude Code" },
];

const EFFORT_OPTIONS: { id: V2EffortLevel; label: string }[] = [
  { id: "low", label: "Low" },
  { id: "medium", label: "Medium" },
  { id: "high", label: "High" },
  { id: "xhigh", label: "XHigh" },
];

const LOGIN_ERRORS: Record<string, string> = {
  ERR_LOGIN_FAILED: "登录程序没有成功结束，请重试",
  ERR_LOGIN_TIMEOUT: "等待授权超时，请重试",
  ERR_LOGIN_NOT_CONFIRMED: "登录程序已结束，但仍显示未登录",
  ERR_LOGIN_START_FAILED: "登录程序没有启动",
};

const QUOTA_REASONS: Record<string, string> = {
  not_installed: "未安装",
  not_signed_in: "未登录",
  cli_does_not_expose_quota: "这个命令行工具不提供剩余额度",
  not_queried: "还没有查询",
  account_changed: "账号已更换，请重新查询",
  query_failed: "查询失败",
  unrecognized_output: "无法识别返回的内容",
  expired: "上次的结果已过期，请重新查询",
};

const aliasTarget = (a: V2ModelAlias) =>
  `${a.harness} / ${a.model_id}${a.effort ? ` (${a.effort})` : ""}`;

export function AccountsProvidersPanel({
  providers,
  aliases,
  presence,
  onReload,
  onProviders,
  onStatus,
}: {
  providers: V2ProviderStatus[];
  aliases: V2ModelAlias[];
  presence: V2PresenceStatus | null;
  onReload: () => Promise<void>;
  /** Puts what a call returned on screen, without waiting for the next reload. */
  onProviders: (changed: V2ProviderStatus[]) => void;
  onStatus: (text: string) => void;
}) {
  const [busyProvider, setBusyProvider] = useState<string | null>(null);
  const [refreshingQuota, setRefreshingQuota] = useState(false);

  // Alias editor form
  const [aliasName, setAliasName] = useState("");
  const [aliasHarness, setAliasHarness] = useState<V2HarnessId>("antigravity");
  const [aliasModel, setAliasModel] = useState("");
  const [aliasEffort, setAliasEffort] = useState<V2EffortLevel>("high");
  const [aliasDesc, setAliasDesc] = useState("");
  const [aliasBusy, setAliasBusy] = useState(false);

  // Alias resolution check
  const [resolveQuery, setResolveQuery] = useState("neon");
  const [resolveResult, setResolveResult] = useState<{ text: string } | null>(null);

  /** The alias whose long target is shown in full. */
  const [openAlias, setOpenAlias] = useState<string | null>(null);

  /** The device code of a sign-in, shown next to it. */
  const [userCodes, setUserCodes] = useState<Record<string, string>>({});

  const refreshQuota = async (provider?: V2ProviderId) => {
    setRefreshingQuota(true);
    try {
      const { providers: fresh } = await window.wovra.v2ProviderRefreshQuota(provider);
      onProviders(fresh);
      const known = fresh.filter((p) => p.quota_status === "known").length;
      onStatus(`已查询额度：${known} 个账号有结果，${fresh.length - known} 个没有`);
    } catch (err) {
      onStatus(`查询额度失败: ${errorText(err)}`);
    } finally {
      setRefreshingQuota(false);
    }
  };

  useEffect(() => {
    if (providers.length === 0) void onReload();
  }, [providers.length, onReload]);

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

  const startLogin = (provider: V2ProviderId, deviceAuth = false) =>
    act(provider, "登录", async () => {
      const { provider: status } = await window.wovra.v2ProviderLoginStart(provider, deviceAuth);
      onProviders([status]);
      return `已启动 ${status.display_name} 登录，请在浏览器中完成授权`;
    });

  const openLoginPage = (provider: V2ProviderId, attemptId: string) =>
    act(provider, "打开授权页面", async () => {
      const page = await window.wovra.v2ProviderLoginOpen(provider, attemptId);
      if (page.user_code) setUserCodes((prev) => ({ ...prev, [attemptId]: page.user_code! }));
      return page.opened ? "已在浏览器中打开授权页面" : "登录程序还没有给出授权页面";
    });

  const cancelLogin = (provider: V2ProviderId, attemptId: string | null) =>
    act(provider, "取消登录", async () => {
      const res = await window.wovra.v2ProviderLoginCancel(provider, attemptId ?? undefined);
      onProviders([res.provider]);
      return res.cancelled ? "已取消登录" : "这次登录已经结束，没有可取消的";
    });

  const logout = (provider: V2ProviderId) =>
    act(provider, "退出登录", async () => {
      const { provider: status } = await window.wovra.v2ProviderLogout(provider);
      onProviders([status]);
      return `已退出 ${status.display_name}`;
    });

  const saveAlias = async () => {
    if (!aliasName.trim() || !aliasModel.trim()) return;
    setAliasBusy(true);
    try {
      await window.wovra.v2AliasesSet({
        alias: aliasName.trim().toLowerCase(),
        harness: aliasHarness,
        model_id: aliasModel.trim(),
        effort: aliasEffort,
        description: aliasDesc.trim(),
      });
      setAliasName("");
      setAliasModel("");
      setAliasDesc("");
      await onReload();
      onStatus(`已保存模型别名 ${aliasName.trim()}`);
    } catch (err) {
      onStatus(`保存别名失败: ${errorText(err)}`);
    } finally {
      setAliasBusy(false);
    }
  };

  const deleteAlias = async (name: string) => {
    try {
      await window.wovra.v2AliasesDelete(name);
      await onReload();
      onStatus(`已删除别名 ${name}`);
    } catch (err) {
      onStatus(`删除别名失败: ${errorText(err)}`);
    }
  };

  // The result appears at the very end of the pane, where it would be cut off.
  const resolveRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!resolveResult) return;
    const reduced =
      document.querySelector(".workbench")?.getAttribute("data-reduce-motion") === "true" ||
      (typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    resolveRef.current?.scrollIntoView({
      block: "nearest",
      behavior: reduced ? "auto" : "smooth",
    });
  }, [resolveResult]);

  const testResolve = async () => {
    if (!resolveQuery.trim()) return;
    try {
      const res = await window.wovra.v2AliasesResolve(resolveQuery.trim());
      setResolveResult({ text: describeResolution(res) });
    } catch (err) {
      setResolveResult({ text: `解析失败: ${errorText(err)}` });
    }
  };

  return (
    <div className="scroll-pane v2-accounts-pane" data-panel="v2-accounts">
      <div className="v2-pane-header">
        <span className="pane-title">订阅账号与额度</span>
        <button
          className="ghost v2-mini-btn"
          data-action="refresh-quota"
          disabled={refreshingQuota}
          onClick={() => void refreshQuota()}
          title="重新查询登录状态与剩余额度"
        >
          {refreshingQuota ? "查询中…" : "刷新额度"}
        </button>
      </div>

      {presence && (
        <div className="sub-card info-card v2-presence-card" data-presence-active={presence.active}>
          <div className="kv-row">
            <strong>顺滑订阅租约</strong>
            <span className={`state-pill ${presence.active ? "ok" : "warn"}`}>
              {presence.screen_locked
                ? "已锁屏，已断开"
                : !presence.online
                  ? "未连接"
                  : presence.active
                    ? "在场有效"
                    : "已暂停"}
            </span>
          </div>
          <div className="v2-muted-note">
            窗口在前台时自动续期。锁屏、休眠或断开连接会立即切断订阅通道；高敏项目从不使用订阅。
          </div>
        </div>
      )}

      {providers.map((p) => {
        const busy = busyProvider === p.provider;
        const tone = !p.installed ? "danger" : p.authenticated ? "ok" : "warn";
        const badgeText = !p.installed
          ? "未安装"
          : p.auth_in_progress
            ? "登录中…"
            : p.authenticated
              ? "已登录"
              : "未登录";
        return (
          <div
            key={p.provider}
            className="sub-card info-card v2-provider-card"
            data-provider={p.provider}
            data-login-state={p.login_state}
            data-quota-status={p.quota_status}
          >
            <div className="kv-row">
              <strong>{p.display_name}</strong>
              <span className={`state-pill ${tone}`}>{badgeText}</span>
            </div>
            {p.version && (
              <div className="kv-row">
                <span>CLI 版本</span>
                <span className="kv-value">{p.version}</span>
              </div>
            )}
            {p.account_label && (
              <div className="kv-row">
                <span>账号</span>
                <span className="kv-value" title={p.account_label}>
                  {p.account_label}
                </span>
              </div>
            )}
            {p.plan_tier && (
              <div className="kv-row">
                <span>订阅档位</span>
                <span className="kv-value">{p.plan_tier}</span>
              </div>
            )}
            {p.needs_refresh && (
              <div className="v2-warn-line">
                令牌即将过期。下次使用前会自动续期，如果不成功会提示你重新登录。
              </div>
            )}
            {p.auth_in_progress && (
              <div className="v2-muted-note">
                正在等待浏览器中的授权。
                {p.login_attempt_id && userCodes[p.login_attempt_id]
                  ? ` 设备码：${userCodes[p.login_attempt_id]}`
                  : ""}
              </div>
            )}
            {p.login_state === "failed" && !p.authenticated && (
              <div className="v2-warn-line" role="alert">
                {LOGIN_ERRORS[p.login_error ?? ""] ?? `登录失败（${p.login_error ?? "原因未知"}）`}
              </div>
            )}
            {p.login_state === "cancelled" && !p.authenticated && (
              <div className="v2-muted-note">上次登录已取消。</div>
            )}
            {p.authenticated && p.quota_status === "unknown" && (
              <div className="kv-row">
                <span>剩余额度</span>
                <span className="kv-value" data-quota-reason={p.quota_reason ?? ""}>
                  未知：{QUOTA_REASONS[p.quota_reason ?? ""] ?? p.quota_reason ?? "没有说明"}
                </span>
              </div>
            )}
            {p.quota_status === "known" && p.quota && (
              <div className="v2-quota-list">
                {p.quota.buckets.map((b) => {
                  const pct =
                    b.remaining_fraction !== null
                      ? Math.max(0, Math.min(100, Math.round(b.remaining_fraction * 100)))
                      : null;
                  return (
                    <div key={`${b.group}:${b.id}`} className="v2-quota-row">
                      <div className="v2-quota-meta">
                        <span>
                          {b.group} · {b.window === "5h" ? "5小时" : b.window === "weekly" ? "周额度" : b.name}
                        </span>
                        <strong>{pct !== null ? `${pct}%` : "—"}</strong>
                      </div>
                      {pct !== null && (
                        <div className="v2-quota-track">
                          <div
                            className={`v2-quota-fill ${pct < 20 ? "low" : pct < 50 ? "mid" : "high"}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      )}
                    </div>
                  );
                })}
                <div className="v2-muted-note">
                  查询于 {new Date(p.quota.updated_at_ms).toLocaleTimeString()}
                </div>
              </div>
            )}
            <div className="v2-btn-row">
              {p.installed && !p.auth_in_progress && !p.authenticated && (
                <button
                  className="primary v2-mini-btn"
                  disabled={busy}
                  data-action="login-start"
                  onClick={() => void startLogin(p.provider)}
                >
                  登录
                </button>
              )}
              {p.auth_in_progress && p.login_page_ready && p.login_attempt_id && (
                <button
                  className="ghost v2-mini-btn"
                  disabled={busy}
                  data-action="login-open"
                  onClick={() => void openLoginPage(p.provider, p.login_attempt_id!)}
                >
                  打开授权页面
                </button>
              )}
              {p.installed && p.auth_in_progress && (
                <button
                  className="danger v2-mini-btn"
                  disabled={busy}
                  data-action="login-cancel"
                  onClick={() => void cancelLogin(p.provider, p.login_attempt_id)}
                >
                  取消登录
                </button>
              )}
              {p.installed && p.authenticated && !p.auth_in_progress && (
                <button
                  className="ghost v2-mini-btn"
                  disabled={busy}
                  onClick={() => void logout(p.provider)}
                >
                  退出登录
                </button>
              )}
            </div>
          </div>
        );
      })}

      <div className="pane-title">模型别名表（跨引擎路由）</div>
      <div className="sub-card info-card v2-aliases-card">
        <div className="v2-alias-list">
          {aliases.map((a) => (
            <div key={a.alias} className="v2-alias-row">
              <div className="v2-alias-main">
                <code>{a.alias}</code>
                <button
                  type="button"
                  className="v2-alias-target"
                  aria-expanded={openAlias === a.alias}
                  aria-label={`${a.alias} 指向 ${aliasTarget(a)}`}
                  title={aliasTarget(a)}
                  onClick={() => setOpenAlias((cur) => (cur === a.alias ? null : a.alias))}
                >
                  {aliasTarget(a)}
                </button>
              </div>
              {!a.builtin && (
                <button
                  className="ghost v2-xs-btn"
                  title={`删除别名 ${a.alias}`}
                  onClick={() => void deleteAlias(a.alias)}
                >
                  ×
                </button>
              )}
            </div>
          ))}
        </div>

        <div className="v2-alias-form">
          <input
            aria-label="新别名"
            placeholder="别名，如 fast-review"
            value={aliasName}
            onChange={(e) => setAliasName(e.target.value)}
          />
          <div className="v2-inline-2">
            <select
              aria-label="别名引擎"
              value={aliasHarness}
              onChange={(e) => setAliasHarness(e.target.value as V2HarnessId)}
            >
              {HARNESS_OPTIONS.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.label}
                </option>
              ))}
            </select>
            <select
              aria-label="思考深度"
              value={aliasEffort}
              onChange={(e) => setAliasEffort(e.target.value as V2EffortLevel)}
            >
              {EFFORT_OPTIONS.map((eff) => (
                <option key={eff.id} value={eff.id}>
                  {eff.label}
                </option>
              ))}
            </select>
          </div>
          <input
            aria-label="目标模型 ID"
            placeholder="模型 ID，如 gpt-6.3-astra"
            value={aliasModel}
            onChange={(e) => setAliasModel(e.target.value)}
          />
          <input
            aria-label="别名说明"
            placeholder="可选说明"
            value={aliasDesc}
            onChange={(e) => setAliasDesc(e.target.value)}
          />
          <button
            className="block"
            disabled={aliasBusy || !aliasName.trim() || !aliasModel.trim()}
            onClick={() => void saveAlias()}
          >
            {aliasBusy ? "保存中…" : "新增 / 更新别名"}
          </button>
        </div>

        <div className="v2-resolve-box">
          <div className="v2-resolve-row">
            <input
              aria-label="校验别名解析"
              value={resolveQuery}
              onChange={(e) => setResolveQuery(e.target.value)}
              placeholder="输入 neon / astra / opus"
            />
            <button
              className="ghost v2-mini-btn v2-resolve-btn"
              data-action="resolve-alias"
              onClick={() => void testResolve()}
            >
              检验解析
            </button>
          </div>
          {resolveResult && (
            <div
              ref={resolveRef}
              className="v2-muted-note v2-wrap v2-resolve-result"
              role="status"
              data-resolve-result="true"
            >
              {resolveResult.text}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

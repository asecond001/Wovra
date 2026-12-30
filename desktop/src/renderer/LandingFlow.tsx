import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  V2HomeMode,
  V2HomeModeChoice,
  V2HomeStatus,
  V2OnboardingSignInStartResult,
  V2OnboardingStatus,
} from "../shared/types";
import { useIme } from "./ime";
import {
  describeOnboardingError,
  formatSecurityCode,
  parsePairingOfferPayload,
} from "./onboardingState";

export interface LandingFlowProps {
  open: boolean;
  /** Whether the user can dismiss Landing back to the workbench without completing (e.g. reopened from Settings). */
  canDismiss: boolean;
  onboarding: V2OnboardingStatus | null;
  homeStatus: V2HomeStatus | null;
  reduceMotion: boolean;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
  onOnboardingChange: (next: V2OnboardingStatus) => void;
  onHomeStatusChange: (next: V2HomeStatus) => void;
  onAddProject: () => Promise<void>;
  /** Reserved Phase 5 callback slot for opening the multi-source Import Wizard. */
  onOpenImportWizard?: () => void;
  onComplete: () => void;
  onDismiss: () => void;
  onStatus: (text: string) => void;
}

const STEP_META = [
  { step: 1 as const, label: "欢迎与登录", desc: "账号或离线开始" },
  { step: 2 as const, label: "Home 与盲中继", desc: "选择主控与加密中转" },
  { step: 3 as const, label: "就绪与开始", desc: "探测本机引擎与项目" },
];

const SOURCE_LABELS: Record<string, string> = {
  claude_code: "Claude Code",
  codex: "Codex",
  lody: "Lody",
  cindy: "Cindy",
};

function defaultHomeChoices(homeStatus: V2HomeStatus | null): V2HomeModeChoice[] {
  return [
    {
      home_mode: "local_embedded_home",
      recommended: true,
      available: homeStatus ? homeStatus.daemon_role_mode !== "paired-remote" : true,
      decides_about_tasks: "this_computer",
      relay_can_read_content: false,
    },
    {
      home_mode: "remote_self_hosted_home",
      recommended: false,
      available: true,
      needs_relaunch: homeStatus ? homeStatus.daemon_role_mode !== "paired-remote" : true,
      decides_about_tasks: "own_device",
      relay_can_read_content: false,
    },
    {
      home_mode: "cloud_managed_home",
      recommended: false,
      available: homeStatus?.cloud.configured ?? false,
      unavailable_reason: homeStatus?.cloud.configured ? null : "ERR_CLOUD_HOME_NOT_CONFIGURED",
      trust_boundary: homeStatus?.cloud ?? {
        configured: false,
        operator: null,
        endpoint: null,
        decides_about_tasks: "cloud_operator",
        operator_can_read_content: true,
        operator_holds_device_keys: false,
      },
    },
  ];
}

function activationLabel(state: string): string {
  switch (state) {
    case "active":
      return "已激活可用";
    case "connecting":
      return "正在连接远端 Home…";
    case "needs_relaunch":
      return "需以 paired-remote 角色重启后激活";
    case "needs_pairing":
      return "需先完成 6 位安全码配对";
    case "revoked":
      return "设备已被远端 Home 吊销";
    case "unavailable":
      return "当前不可用";
    default:
      return "尚未选择";
  }
}

export function LandingFlow({
  open,
  canDismiss,
  onboarding,
  homeStatus,
  reduceMotion,
  hasHostApproval = false,
  onJumpToHostBar,
  onOnboardingChange,
  onHomeStatusChange,
  onAddProject,
  onOpenImportWizard,
  onComplete,
  onDismiss,
  onStatus,
}: LandingFlowProps) {
  const [step, setStep] = useState<1 | 2 | 3>(() => {
    const raw = onboarding?.current_step ?? 1;
    return raw >= 3 ? 3 : raw === 2 ? 2 : 1;
  });
  const [closing, setClosing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Step 1: Account sign-in
  const [authMethod, setAuthMethod] = useState<"email" | "oauth">("email");
  const [email, setEmail] = useState("");
  const [oauthProvider, setOauthProvider] = useState("github");
  const [customServiceOpen, setCustomServiceOpen] = useState(false);
  const [customServiceUrl, setCustomServiceUrl] = useState("");
  const [customServiceLoopback, setCustomServiceLoopback] = useState(false);
  const [signInAttempt, setSignInAttempt] = useState<V2OnboardingSignInStartResult | null>(null);
  const [emailCode, setEmailCode] = useState("");
  const [callbackUrl, setCallbackUrl] = useState("");

  // Step 2: Home & Zero-Trust Blind Relay selection
  const [selectedMode, setSelectedMode] = useState<V2HomeMode>(
    onboarding?.home_mode ?? "local_embedded_home"
  );
  const [lanAccess, setLanAccess] = useState<boolean>(homeStatus?.lan_access ?? false);
  const [relayUrl, setRelayUrl] = useState<string>(homeStatus?.relay?.url ?? "");
  const [relayAutostart, setRelayAutostart] = useState<boolean>(homeStatus?.autostart ?? true);
  const [relayLoopback, setRelayLoopback] = useState<boolean>(
    homeStatus?.relay?.allow_insecure_loopback ?? false
  );
  const [relayCaPem, setRelayCaPem] = useState("");
  const [relayAdvancedOpen, setRelayAdvancedOpen] = useState(false);

  // Step 2 (Remote Home)
  const [pairingOfferPaste, setPairingOfferPaste] = useState("");
  const [remoteDeviceId, setRemoteDeviceId] = useState(homeStatus?.remote?.target.device_id ?? "");
  const [remoteDisplayName, setRemoteDisplayName] = useState(
    homeStatus?.remote?.target.display_name ?? ""
  );
  const [remoteCertFp, setRemoteCertFp] = useState(homeStatus?.remote?.target.home_cert_fp ?? "");
  const [remoteLanAddr, setRemoteLanAddr] = useState(homeStatus?.remote?.target.lan_addr ?? "");
  const [remoteRelayUrl, setRemoteRelayUrl] = useState(homeStatus?.remote?.target.relay_url ?? "");
  const [remoteLoopback, setRemoteLoopback] = useState(
    homeStatus?.remote?.target.allow_insecure_loopback ?? false
  );
  const [cloudConsent, setCloudConsent] = useState(false);

  // Step 3: Local CLI & import probes
  const [probing, setProbing] = useState(false);

  const ime = useIme();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeTimerRef = useRef(0);
  const wasOpenRef = useRef(false);
  const onOnboardingChangeRef = useRef(onOnboardingChange);
  onOnboardingChangeRef.current = onOnboardingChange;

  // Reset local form fields from fresh backend snapshot whenever Landing opens
  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!justOpened) return;
    const raw = onboarding?.current_step ?? 1;
    setStep(raw >= 3 ? 3 : raw === 2 ? 2 : 1);
    setSelectedMode(onboarding?.home_mode ?? "local_embedded_home");
    setLanAccess(homeStatus?.lan_access ?? false);
    setRelayUrl(homeStatus?.relay?.url ?? "");
    setRelayAutostart(homeStatus?.autostart ?? true);
    setRelayLoopback(homeStatus?.relay?.allow_insecure_loopback ?? false);
    setRelayCaPem("");
    setRelayAdvancedOpen(false);
    setPairingOfferPaste("");
    setRemoteDeviceId(homeStatus?.remote?.target.device_id ?? "");
    setRemoteDisplayName(homeStatus?.remote?.target.display_name ?? "");
    setRemoteCertFp(homeStatus?.remote?.target.home_cert_fp ?? "");
    setRemoteLanAddr(homeStatus?.remote?.target.lan_addr ?? "");
    setRemoteRelayUrl(homeStatus?.remote?.target.relay_url ?? "");
    setRemoteLoopback(homeStatus?.remote?.target.allow_insecure_loopback ?? false);
    setError(null);
    setNotice(null);
  }, [open, onboarding, homeStatus]);

  // Sync home_mode when backend pushes updates while open
  useEffect(() => {
    if (!open) return;
    if (onboarding?.home_mode) setSelectedMode(onboarding.home_mode);
  }, [open, onboarding?.home_mode]);

  useEffect(() => {
    if (!open || !homeStatus) return;
    setLanAccess(homeStatus.lan_access);
    if (homeStatus.relay?.url && !relayUrl) {
      setRelayUrl(homeStatus.relay.url);
      setRelayLoopback(homeStatus.relay.allow_insecure_loopback);
    }
    if (homeStatus.remote?.target) {
      const t = homeStatus.remote.target;
      if (!remoteDeviceId) setRemoteDeviceId(t.device_id);
      if (!remoteCertFp) setRemoteCertFp(t.home_cert_fp);
      if (!remoteLanAddr && t.lan_addr) setRemoteLanAddr(t.lan_addr);
      if (!remoteRelayUrl && t.relay_url) setRemoteRelayUrl(t.relay_url);
      if (!remoteDisplayName && t.display_name) setRemoteDisplayName(t.display_name);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, homeStatus]);

  const finishWithMotion = useCallback(
    (cb: () => void) => {
      window.clearTimeout(closeTimerRef.current);
      if (reduceMotion) {
        cb();
        return;
      }
      setClosing(true);
      closeTimerRef.current = window.setTimeout(() => {
        setClosing(false);
        cb();
      }, 280);
    },
    [reduceMotion]
  );

  // Focus & keyboard trap (keeps `.host-stack` reachable via F6!)
  useEffect(() => {
    if (!open) {
      window.clearTimeout(closeTimerRef.current);
      setClosing(false);
      return;
    }
    requestAnimationFrame(() => {
      const firstBtn = dialogRef.current?.querySelector<HTMLElement>(
        'button:not(:disabled), input:not(:disabled)'
      );
      firstBtn?.focus();
    });
    const onKey = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape" && canDismiss) {
        if (document.activeElement?.closest(".host-stack")) return;
        e.preventDefault();
        finishWithMotion(onDismiss);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(closeTimerRef.current);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, canDismiss, finishWithMotion, onDismiss]);

  // Step 3 probe loader
  const loadProbes = useCallback(async () => {
    setProbing(true);
    try {
      const fresh = await window.wovra.v2OnboardingStatus({ include_probes: true });
      onOnboardingChangeRef.current(fresh);
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setProbing(false);
    }
  }, []);

  useEffect(() => {
    if (open && step === 3 && !onboarding?.providers) {
      void loadProbes();
    }
  }, [open, step, onboarding?.providers, loadProbes]);

  const choices = useMemo(
    () =>
      onboarding?.home_modes && onboarding.home_modes.length > 0
        ? onboarding.home_modes
        : defaultHomeChoices(homeStatus),
    [onboarding?.home_modes, homeStatus]
  );

  const remoteSecurityCode = useMemo(() => formatSecurityCode(remoteCertFp), [remoteCertFp]);

  if (!open) return null;

  const accountService = onboarding?.account_service ?? {
    configured: false,
    service: null,
    methods: [],
  };
  const availableMethods = accountService.methods;
  const canSignIn = accountService.configured || customServiceUrl.trim().length > 0;

  const handleSignInStart = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const svc = customServiceUrl.trim()
        ? {
            kind: "http" as const,
            url: customServiceUrl.trim(),
            allow_insecure_loopback: customServiceLoopback,
          }
        : undefined;
      const res = await window.wovra.v2OnboardingSignInStart({
        method: authMethod,
        ...(authMethod === "email" ? { email: email.trim() } : { provider: oauthProvider }),
        ...(svc ? { service: svc } : {}),
      });
      setSignInAttempt(res);
      if (res.method === "oauth" && res.authorize_url) {
        await window.wovra.v2OnboardingOpenAuthorizeUrl(res.authorize_url);
        setNotice("已在系统浏览器打开授权页，完成后请粘贴回调链接以完成验证。");
      } else {
        setNotice("验证码已发起，请输入收到的验证码完成登录。");
      }
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSignInComplete = async () => {
    if (!signInAttempt) return;
    setBusy(true);
    setError(null);
    try {
      const next = await window.wovra.v2OnboardingSignInComplete(
        signInAttempt.method === "email"
          ? { attempt_id: signInAttempt.attempt_id, code: emailCode.trim() }
          : { attempt_id: signInAttempt.attempt_id, callback_url: callbackUrl.trim() }
      );
      onOnboardingChange(next);
      setSignInAttempt(null);
      setEmailCode("");
      setCallbackUrl("");
      setNotice("账号登录成功，凭据已写入系统安全存储。");
      setStep(2);
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSkipLocal = async (continueSetup: boolean) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const next = await window.wovra.v2OnboardingSkipLocal({ continue_setup: continueSetup });
      onOnboardingChange(next);
      const hs = await window.wovra.v2HomeStatus().catch(() => null);
      if (hs) onHomeStatusChange(hs);
      if (!continueSetup && next.completed) {
        onStatus("已切换为仅本地离线模式，直接进入工作台");
        finishWithMotion(onComplete);
      } else {
        setNotice("已选择本地离线使用（无外网账号依赖），可继续配置本机 Home 与盲中继。");
        setStep(2);
      }
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleParsePairingOffer = () => {
    setError(null);
    const parsed = parsePairingOfferPayload(pairingOfferPaste);
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }
    const { target, securityCode } = parsed.data;
    if (target.device_id) setRemoteDeviceId(target.device_id);
    if (target.display_name) setRemoteDisplayName(target.display_name);
    if (target.home_cert_fp) setRemoteCertFp(target.home_cert_fp);
    if (target.lan_addr) setRemoteLanAddr(target.lan_addr);
    if (target.relay_url) setRemoteRelayUrl(target.relay_url);
    setNotice(`已解析配对载荷，请核对 6 组安全码：${securityCode}`);
  };

  const handleApplyHomeMode = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      // Ensure auth_mode is initialized (skip_local continue_setup) if user jumped directly to Step 2
      if (!onboarding || onboarding.auth_mode === "uninitialized") {
        const skipped = await window.wovra.v2OnboardingSkipLocal({ continue_setup: true });
        onOnboardingChange(skipped);
      }

      if (selectedMode === "local_embedded_home") {
        const nextOb = await window.wovra.v2OnboardingSetHomeMode({
          home_mode: "local_embedded_home",
          lan_access: lanAccess,
        });
        onOnboardingChange(nextOb);
        if (relayUrl.trim()) {
          const nextHome = await window.wovra.v2HomeConfigureRelay({
            relay_url: relayUrl.trim(),
            ...(relayCaPem.trim() ? { relay_ca_pem: relayCaPem.trim() } : {}),
            allow_insecure_loopback: relayLoopback,
            enabled: true,
            start_home: relayAutostart,
          });
          onHomeStatusChange(nextHome);
        } else {
          const nextHome = await window.wovra.v2HomeStatus();
          onHomeStatusChange(nextHome);
        }
        setNotice("已应用本机 Home 配置。");
        setStep(3);
      } else if (selectedMode === "remote_self_hosted_home") {
        const nextOb = await window.wovra.v2OnboardingSetHomeMode({
          home_mode: "remote_self_hosted_home",
          remote: {
            device_id: remoteDeviceId.trim(),
            ...(remoteDisplayName.trim() ? { display_name: remoteDisplayName.trim() } : {}),
            ...(remoteLanAddr.trim() ? { lan_addr: remoteLanAddr.trim() } : {}),
            ...(remoteRelayUrl.trim() ? { relay_url: remoteRelayUrl.trim() } : {}),
            allow_insecure_loopback: remoteLoopback,
            home_cert_fp: remoteCertFp.trim().toLowerCase(),
          },
        });
        onOnboardingChange(nextOb);
        const nextHome = await window.wovra.v2HomeStatus().catch(() => null);
        if (nextHome) onHomeStatusChange(nextHome);
        if (nextOb.home_activation.state === "active") {
          setNotice("远端自有 Home 已连通并验证通过。");
          setStep(3);
        } else {
          setNotice(
            `已保存远端 Home 目标（当前状态：${activationLabel(nextOb.home_activation.state)}）。`
          );
        }
      } else {
        const nextOb = await window.wovra.v2OnboardingSetHomeMode({
          home_mode: "cloud_managed_home",
          accept_trust_boundary: cloudConsent,
        });
        onOnboardingChange(nextOb);
        setStep(3);
      }
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCompleteOnboarding = async () => {
    setBusy(true);
    setError(null);
    try {
      const done = await window.wovra.v2OnboardingComplete();
      onOnboardingChange(done);
      const hs = await window.wovra.v2HomeStatus().catch(() => null);
      if (hs) onHomeStatusChange(hs);
      onStatus("引导已完成，欢迎进入 Wovra 工作台");
      finishWithMotion(onComplete);
    } catch (err) {
      setError(describeOnboardingError(err));
    } finally {
      setBusy(false);
    }
  };

  const providers = onboarding?.providers ?? [];
  const importSources = onboarding?.import_sources?.sources ?? [];
  const totalImportEntries = importSources.reduce((acc, s) => acc + s.entries, 0);

  return (
    <div
      className="landing-overlay motion-landing"
      data-modal="landing"
      data-landing-step={step}
      data-closing={closing ? "true" : "false"}
      role="dialog"
      aria-label="Wovra 初次使用引导"
    >
      <div ref={dialogRef} className="landing-card motion-landing-card" data-closing={closing ? "true" : "false"}>
        <header className="landing-head">
          <div className="landing-brand">
            <svg className="brand-mark" viewBox="0 0 22 22" aria-hidden="true">
              <rect width="22" height="22" rx="6.5" />
              <path d="M5.5 7.5 8.25 14.5 11 8.75l2.75 5.75 2.75-7" />
            </svg>
            <div>
              <strong>Wovra</strong>
              <span className="landing-brand-sub">跨设备多模型 AI 开发工作台</span>
            </div>
          </div>

          <nav className="landing-stepper" aria-label="引导步骤">
            {STEP_META.map((item) => {
              const active = step === item.step;
              const done = step > item.step;
              return (
                <button
                  key={item.step}
                  type="button"
                  className={`landing-step-pill ${active ? "active" : ""} ${done ? "done" : ""}`}
                  data-landing-step-tab={item.step}
                  aria-current={active ? "step" : undefined}
                  onClick={() => {
                    setError(null);
                    setStep(item.step);
                  }}
                >
                  <span className="landing-step-num">{done ? "✓" : item.step}</span>
                  <span className="landing-step-label">{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="landing-head-actions">
            {hasHostApproval && onJumpToHostBar && (
              <button
                type="button"
                className="ghost modal-host-jump-btn"
                data-action="jump-to-hostbar"
                onClick={onJumpToHostBar}
              >
                待审批 (F6)
              </button>
            )}
            {canDismiss && (
              <button
                type="button"
                className="icon-button"
                data-action="close-landing"
                aria-label="关闭引导页"
                onClick={() => finishWithMotion(onDismiss)}
              >
                ×
              </button>
            )}
          </div>
        </header>

        <div className="landing-body wv-scrollable">
          {onboarding?.session_cleanup_pending && (
            <div className="landing-banner warn" role="status" data-landing-cleanup="true">
              安全存储正在后台清理旧登录会话凭据，清理完成前系统将自动重试。
            </div>
          )}
          {error && (
            <div className="landing-banner danger" role="alert" data-landing-error="true">
              {error}
            </div>
          )}
          {notice && (
            <div className="landing-banner info" role="status" data-landing-notice="true">
              {notice}
            </div>
          )}

          {step === 1 && (
            <section className="landing-section" data-landing-panel="step-1">
              <div className="landing-hero">
                <h1>欢迎使用 Wovra</h1>
                <p>
                  对话即工作流：本地强一致执行、跨设备零信任加密同步、自由切换 Claude / Codex /
                  Antigravity。可随时登录账号发现设备，或零依赖纯本地离线工作。
                </p>
              </div>

              {onboarding?.auth_mode === "signed_in" && onboarding.account ? (
                <div className="landing-account-box" data-landing-signed-in="true">
                  <div className="landing-account-row">
                    <div>
                      <strong>
                        {onboarding.account.display_name ||
                          onboarding.account.email ||
                          onboarding.account.account_id}
                      </strong>
                      <div className="v2-muted-note">
                        账号 ID：{onboarding.account.account_id} · 会话状态：
                        {onboarding.account.session === "active" ? "有效（安全存储托管）" : "已过期，需重新登录"}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="primary"
                      data-action="landing-next-step2"
                      onClick={() => setStep(2)}
                    >
                      继续配置 Home →
                    </button>
                  </div>
                </div>
              ) : (
                <div className="landing-auth-grid">
                  <div className="landing-panel-card">
                    <div className="landing-card-head">
                      <strong>账号登录（跨设备自动发现 · 可选）</strong>
                      <span
                        className={`v2-tag ${accountService.configured ? "ok" : ""}`}
                        data-account-service-configured={String(accountService.configured)}
                      >
                        {accountService.configured ? "账号服务已就绪" : "未配置远端账号服务"}
                      </span>
                    </div>
                    <p className="v2-muted-note">
                      账号控制面仅记录设备目录与路由，不持有端到端加密私钥，也不读取代码或对话；令牌仅保存在系统安全存储。
                    </p>

                    {!accountService.configured && (
                      <div className="landing-unconfigured-note">
                        当前环境未配置默认账号服务地址。你可以直接点击右侧「跳过登录，仅本地离线使用」，或展开填写自建账号服务 URL。
                        <button
                          type="button"
                          className="ghost v2-xs-btn"
                          onClick={() => setCustomServiceOpen((v) => !v)}
                        >
                          {customServiceOpen ? "收起自建服务" : "配置自建账号服务"}
                        </button>
                      </div>
                    )}

                    {customServiceOpen && (
                      <div className="landing-inline-form">
                        <input
                          type="url"
                          value={customServiceUrl}
                          onChange={(e) => setCustomServiceUrl(e.target.value)}
                          placeholder="https://accounts.example.com"
                          aria-label="自建账号服务地址"
                          {...ime.handlers}
                        />
                        <label className="landing-check">
                          <input
                            type="checkbox"
                            checked={customServiceLoopback}
                            onChange={(e) => setCustomServiceLoopback(e.target.checked)}
                          />
                          <span>允许本机回环 http:// 调试</span>
                        </label>
                      </div>
                    )}

                    {canSignIn && (
                      <div className="landing-auth-form">
                        <div className="landing-method-tabs" role="tablist" aria-label="登录方式">
                          <button
                            type="button"
                            role="tab"
                            aria-selected={authMethod === "email"}
                            disabled={
                              accountService.configured &&
                              availableMethods.length > 0 &&
                              !availableMethods.includes("email")
                            }
                            className={authMethod === "email" ? "active" : ""}
                            onClick={() => setAuthMethod("email")}
                          >
                            邮箱验证码
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={authMethod === "oauth"}
                            disabled={
                              accountService.configured &&
                              availableMethods.length > 0 &&
                              !availableMethods.includes("oauth")
                            }
                            className={authMethod === "oauth" ? "active" : ""}
                            onClick={() => setAuthMethod("oauth")}
                          >
                            浏览器 OAuth
                          </button>
                        </div>

                        {authMethod === "email" ? (
                          <div className="landing-inline-form">
                            <input
                              type="email"
                              value={email}
                              onChange={(e) => setEmail(e.target.value)}
                              placeholder="name@example.com"
                              aria-label="登录邮箱"
                              {...ime.handlers}
                            />
                            <button
                              type="button"
                              className="primary"
                              disabled={busy || !email.trim()}
                              onClick={() => void handleSignInStart()}
                            >
                              发送验证码
                            </button>
                          </div>
                        ) : (
                          <div className="landing-inline-form">
                            <select
                              aria-label="OAuth 提供商"
                              value={oauthProvider}
                              onChange={(e) => setOauthProvider(e.target.value)}
                            >
                              <option value="github">GitHub</option>
                              <option value="google">Google</option>
                            </select>
                            <button
                              type="button"
                              className="primary"
                              disabled={busy}
                              onClick={() => void handleSignInStart()}
                            >
                              打开浏览器登录
                            </button>
                          </div>
                        )}

                        {signInAttempt && (
                          <div className="landing-verify-box">
                            {signInAttempt.method === "email" ? (
                              <>
                                <input
                                  type="text"
                                  value={emailCode}
                                  onChange={(e) => setEmailCode(e.target.value)}
                                  placeholder="输入收到的验证码"
                                  aria-label="邮箱验证码"
                                  {...ime.handlers}
                                />
                                <button
                                  type="button"
                                  className="primary"
                                  disabled={busy || !emailCode.trim()}
                                  onClick={() => void handleSignInComplete()}
                                >
                                  验证并登录
                                </button>
                              </>
                            ) : (
                              <>
                                <input
                                  type="text"
                                  value={callbackUrl}
                                  onChange={(e) => setCallbackUrl(e.target.value)}
                                  placeholder="wovra://auth/callback?code=...&state=..."
                                  aria-label="OAuth 回调地址"
                                  {...ime.handlers}
                                />
                                <button
                                  type="button"
                                  className="primary"
                                  disabled={busy || !callbackUrl.trim()}
                                  onClick={() => void handleSignInComplete()}
                                >
                                  完成回调验证
                                </button>
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="landing-panel-card landing-offline-card">
                    <div className="landing-card-head">
                      <strong>本地离线工作（零外部依赖）</strong>
                      <span className="v2-tag ok">立即可用</span>
                    </div>
                    <p className="v2-muted-note">
                      无需注册或联网账号即可使用全部本地多模型编码、Diff、PTY 与局域网配对能力，后续可随时在设置中补登账号。
                    </p>
                    <div className="landing-offline-actions">
                      <button
                        type="button"
                        className="primary"
                        data-action="landing-skip-local"
                        disabled={busy}
                        onClick={() => void handleSkipLocal(true)}
                      >
                        跳过登录，仅本地离线使用
                      </button>
                      <button
                        type="button"
                        className="ghost"
                        data-action="landing-skip-direct"
                        disabled={busy}
                        onClick={() => void handleSkipLocal(false)}
                      >
                        直接纯离线进入工作台
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </section>
          )}

          {step === 2 && (
            <section className="landing-section" data-landing-panel="step-2">
              <div className="landing-hero compact">
                <h1>选择 Home 与零信任盲中继模式</h1>
                <p>
                  决定谁作为状态权威端与跨网通道。信任边界透明可见，后续可随时在「设置 → 设备与配对」切换。
                </p>
              </div>

              <div className="landing-mode-grid" role="radiogroup" aria-label="Home 模式">
                {choices.map((c) => {
                  const active = selectedMode === c.home_mode;
                  const disabled = !c.available;
                  const title =
                    c.home_mode === "local_embedded_home"
                      ? "本机 Home + 零信任盲中继"
                      : c.home_mode === "remote_self_hosted_home"
                        ? "连接我的另一台远程 Home"
                        : "官方云端托管 Home";
                  const subtitle =
                    c.home_mode === "local_embedded_home"
                      ? "代码与对话 100% 留在本机，可选开启零信任盲中继供手机/多设备跨网访问。"
                      : c.home_mode === "remote_self_hosted_home"
                        ? "由家中常开 PC 或独享 VPS 作为 Home，局域网优先直连、跨网自动回退盲中继。"
                        : "免常开设备的云端托管协调端（预留协议接口，当前版本尚未配置官方端点）。";

                  return (
                    <button
                      key={c.home_mode}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      disabled={disabled}
                      data-home-mode-card={c.home_mode}
                      className={`landing-mode-card ${active ? "active" : ""} ${disabled ? "disabled" : ""}`}
                      onClick={() => {
                        setError(null);
                        setSelectedMode(c.home_mode);
                      }}
                    >
                      <div className="landing-mode-head">
                        <strong>{title}</strong>
                        {c.recommended && <span className="v2-tag ok">推荐</span>}
                        {c.home_mode === "cloud_managed_home" && !c.available && (
                          <span className="v2-tag">未配置 · 预留</span>
                        )}
                        {c.home_mode === "remote_self_hosted_home" && c.needs_relaunch && (
                          <span className="v2-tag">需重启模式</span>
                        )}
                      </div>
                      <p className="landing-mode-desc">{subtitle}</p>
                      <div className="landing-trust-list">
                        {c.home_mode === "cloud_managed_home" ? (
                          <>
                            <span className="landing-trust-item warn">
                              运营方可读内容：
                              {c.trust_boundary?.operator_can_read_content === false ? "否" : "是（透明披露）"}
                            </span>
                            <span className="landing-trust-item">
                              设备私钥留在本机：
                              {c.trust_boundary?.operator_holds_device_keys ? "否" : "是"}
                            </span>
                          </>
                        ) : (
                          <>
                            <span className="landing-trust-item ok">
                              盲中继可读对话与代码：否 (can_read_content: false)
                            </span>
                            <span className="landing-trust-item">
                              任务权威裁决：
                              {c.home_mode === "local_embedded_home" ? "当前本机" : "你的另一台自有设备"}
                            </span>
                          </>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>

              {selectedMode === "local_embedded_home" && (
                <div className="landing-config-card" data-home-config="local_embedded_home">
                  <div className="landing-card-head">
                    <strong>本机 Home 与零信任盲中继设置</strong>
                    <span className="v2-tag ok">端到端加密 · 中继零密钥</span>
                  </div>
                  <div className="landing-form-row">
                    <label>
                      <span>盲中继地址（可选，留空仅本机/局域网使用）</span>
                      <input
                        type="url"
                        data-input="landing-relay-url"
                        value={relayUrl}
                        onChange={(e) => setRelayUrl(e.target.value)}
                        placeholder="wss://relay.example.com"
                        {...ime.handlers}
                      />
                    </label>
                  </div>
                  <div className="landing-checks-row">
                    <label className="landing-check">
                      <input
                        type="checkbox"
                        data-input="landing-lan-access"
                        checked={lanAccess}
                        onChange={(e) => setLanAccess(e.target.checked)}
                      />
                      <span>允许局域网设备直连（LAN 优先）</span>
                    </label>
                    <label className="landing-check">
                      <input
                        type="checkbox"
                        data-input="landing-relay-autostart"
                        checked={relayAutostart}
                        onChange={(e) => setRelayAutostart(e.target.checked)}
                      />
                      <span>配置中继后随守护进程自动启动</span>
                    </label>
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      onClick={() => setRelayAdvancedOpen((v) => !v)}
                    >
                      {relayAdvancedOpen ? "收起高级选项" : "高级：自建 CA / 回环调试"}
                    </button>
                  </div>
                  {relayAdvancedOpen && (
                    <div className="landing-advanced-box">
                      <label className="landing-check">
                        <input
                          type="checkbox"
                          data-input="landing-relay-loopback"
                          checked={relayLoopback}
                          onChange={(e) => setRelayLoopback(e.target.checked)}
                        />
                        <span>仅本机测试允许非加密回环地址（ws://127.0.0.1:...）</span>
                      </label>
                      <label>
                        <span>自建中继 CA 公钥证书（PEM，仅公钥，严禁私钥）</span>
                        <textarea
                          rows={3}
                          data-input="landing-relay-ca"
                          value={relayCaPem}
                          onChange={(e) => setRelayCaPem(e.target.value)}
                          placeholder="-----BEGIN CERTIFICATE-----&#10;..."
                          {...ime.handlers}
                        />
                      </label>
                    </div>
                  )}
                </div>
              )}

              {selectedMode === "remote_self_hosted_home" && (
                <div className="landing-config-card" data-home-config="remote_self_hosted_home">
                  <div className="landing-card-head">
                    <strong>绑定另一台自有设备作为远程 Home</strong>
                    {homeStatus?.remote?.link && (
                      <span className="v2-tag">
                        状态：{homeStatus.remote.link.state}
                        {homeStatus.remote.link.route
                          ? ` · 路由 ${homeStatus.remote.link.route.toUpperCase()}`
                          : ""}
                      </span>
                    )}
                  </div>
                  <div className="landing-form-row">
                    <label>
                      <span>粘贴配对载荷 JSON（自动填充地址、指纹与安全码）</span>
                      <div className="landing-inline-form">
                        <input
                          type="text"
                          data-input="landing-remote-offer"
                          value={pairingOfferPaste}
                          onChange={(e) => setPairingOfferPaste(e.target.value)}
                          placeholder='{"v":2,"kind":"wovra.pairing_offer",...}'
                          {...ime.handlers}
                        />
                        <button
                          type="button"
                          className="ghost"
                          data-action="landing-parse-offer"
                          onClick={handleParsePairingOffer}
                        >
                          解析载荷
                        </button>
                      </div>
                    </label>
                  </div>
                  <div className="landing-two-col">
                    <label>
                      <span>远端 Home 设备 ID *</span>
                      <input
                        type="text"
                        data-input="landing-remote-device-id"
                        value={remoteDeviceId}
                        onChange={(e) => setRemoteDeviceId(e.target.value)}
                        placeholder="home-mac-studio"
                        {...ime.handlers}
                      />
                    </label>
                    <label>
                      <span>显示名称（可选）</span>
                      <input
                        type="text"
                        value={remoteDisplayName}
                        onChange={(e) => setRemoteDisplayName(e.target.value)}
                        placeholder="Studio Mac"
                        {...ime.handlers}
                      />
                    </label>
                    <label>
                      <span>局域网地址 host:port（可选）</span>
                      <input
                        type="text"
                        data-input="landing-remote-lan"
                        value={remoteLanAddr}
                        onChange={(e) => setRemoteLanAddr(e.target.value)}
                        placeholder="192.168.1.20:7001"
                        {...ime.handlers}
                      />
                    </label>
                    <label>
                      <span>盲中继 URL（可选）</span>
                      <input
                        type="url"
                        data-input="landing-remote-relay"
                        value={remoteRelayUrl}
                        onChange={(e) => setRemoteRelayUrl(e.target.value)}
                        placeholder="wss://relay.example.com"
                        {...ime.handlers}
                      />
                    </label>
                  </div>
                  <div className="landing-form-row">
                    <label>
                      <span>Home 证书 SHA-256 指纹（64 位十六进制）*</span>
                      <input
                        type="text"
                        data-input="landing-remote-fp"
                        value={remoteCertFp}
                        onChange={(e) => setRemoteCertFp(e.target.value)}
                        placeholder="64 位十六进制证书指纹"
                        {...ime.handlers}
                      />
                    </label>
                  </div>
                  {remoteSecurityCode && (
                    <div className="landing-security-code" data-remote-security-code={remoteSecurityCode}>
                      <span>安全核验码（请与远端 Home 屏幕核对一致）：</span>
                      <code>{remoteSecurityCode}</code>
                    </div>
                  )}
                  <label className="landing-check">
                    <input
                      type="checkbox"
                      checked={remoteLoopback}
                      onChange={(e) => setRemoteLoopback(e.target.checked)}
                    />
                    <span>允许回环调试地址</span>
                  </label>
                  {onboarding?.home_activation && onboarding.home_mode === "remote_self_hosted_home" && (
                    <div className="v2-muted-note" data-remote-activation={onboarding.home_activation.state}>
                      激活状态：{activationLabel(onboarding.home_activation.state)}
                      {onboarding.home_activation.message ? ` — ${onboarding.home_activation.message}` : ""}
                    </div>
                  )}
                </div>
              )}

              {selectedMode === "cloud_managed_home" && (
                <div className="landing-config-card" data-home-config="cloud_managed_home">
                  <div className="landing-card-head">
                    <strong>官方云端托管 Home（信任边界说明）</strong>
                    <span className="v2-tag">当前未配置</span>
                  </div>
                  <p className="v2-muted-note">
                    云端托管模式下，云端协调服务会读取任务与会话同步元数据（设备私钥仍仅留在本机）。当前版本仅预留协议接口，尚未接入官方云端端点。
                  </p>
                  <label className="landing-check">
                    <input
                      type="checkbox"
                      checked={cloudConsent}
                      onChange={(e) => setCloudConsent(e.target.checked)}
                    />
                    <span>我已了解云端托管 Home 的信任边界</span>
                  </label>
                </div>
              )}
            </section>
          )}

          {step === 3 && (
            <section className="landing-section" data-landing-panel="step-3">
              <div className="landing-hero compact">
                <h1>准备就绪，开始工作</h1>
                <p>
                  已探测本机已安装的 AI 编程引擎与可导入的历史对话。点击下方即可打开项目或直接进入工作台。
                </p>
              </div>

              <div className="landing-ready-grid">
                <div className="landing-panel-card">
                  <div className="landing-card-head">
                    <strong>本机 CLI 引擎探测</strong>
                    <button
                      type="button"
                      className="ghost v2-xs-btn"
                      disabled={probing}
                      onClick={() => void loadProbes()}
                    >
                      {probing ? "探测中…" : "重新探测"}
                    </button>
                  </div>
                  <div className="landing-probe-list" data-landing-providers="true">
                    {providers.length === 0 ? (
                      <div className="v2-muted-note">
                        {probing ? "正在探测 Claude Code / Codex / Antigravity…" : "暂未返回探测数据"}
                      </div>
                    ) : (
                      providers.map((p) => (
                        <div key={p.provider} className="landing-probe-row">
                          <div>
                            <strong>{p.display_name}</strong>
                            <span className="v2-muted-note">
                              {p.installed ? p.version || "已安装" : "未安装 CLI"}
                              {p.plan_tier ? ` · ${p.plan_tier}` : ""}
                            </span>
                          </div>
                          <span className={`v2-tag ${p.authenticated ? "ok" : ""}`}>
                            {p.authenticated ? "已登录" : p.installed ? "待登录" : "未安装"}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                <div className="landing-panel-card">
                  <div className="landing-card-head">
                    <strong>外部历史对话与快速开始</strong>
                    <span className="v2-tag" data-landing-import-count={importSources.length}>
                      {importSources.length} 个来源 · {totalImportEntries} 项
                    </span>
                  </div>
                  {importSources.length > 0 ? (
                    <div className="landing-probe-list">
                      {importSources.map((src) => {
                        const tail = src.path.split(/[\\/]/).filter(Boolean).slice(-2).join("/");
                        return (
                          <div key={`${src.source_app}:${src.path}`} className="landing-probe-row">
                            <div>
                              <strong>{SOURCE_LABELS[src.source_app] ?? src.source_app}</strong>
                              <span className="v2-muted-note" title={src.path}>
                                {src.entries} 条记录/目录{tail ? ` · …/${tail}` : ""}
                              </span>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="v2-muted-note">
                      未在默认路径发现外部会话，也可稍后在导入向导中手动指定目录。
                    </p>
                  )}

                  <div className="landing-quickstart-actions">
                    <button
                      type="button"
                      className="ghost"
                      data-action="landing-open-project"
                      onClick={() => void onAddProject()}
                    >
                      打开本地项目
                    </button>
                    <button
                      type="button"
                      className="ghost"
                      data-action="landing-open-import"
                      onClick={() => {
                        if (onOpenImportWizard) onOpenImportWizard();
                        else onStatus("导入向导入口已预留，进入工作台后可在 Phase 5 导入面板使用");
                      }}
                    >
                      前往导入历史对话
                    </button>
                  </div>
                </div>
              </div>
            </section>
          )}
        </div>

        <footer className="landing-foot">
          <div className="landing-foot-left">
            {step > 1 && (
              <button
                type="button"
                className="ghost"
                disabled={busy}
                onClick={() => {
                  setError(null);
                  setStep((s) => (s === 3 ? 2 : 1));
                }}
              >
                ← 上一步
              </button>
            )}
          </div>
          <div className="landing-foot-right">
            {step === 1 && (
              <button
                type="button"
                className="ghost"
                disabled={busy}
                onClick={() => {
                  setError(null);
                  setStep(2);
                }}
              >
                下一步：选择 Home →
              </button>
            )}
            {step === 2 && (
              <button
                type="button"
                className="primary"
                data-action="landing-save-home-mode"
                disabled={
                  busy ||
                  (selectedMode === "cloud_managed_home" &&
                    !choices.find((c) => c.home_mode === "cloud_managed_home")?.available)
                }
                onClick={() => void handleApplyHomeMode()}
              >
                {busy ? "保存中…" : "保存并继续 →"}
              </button>
            )}
            {step === 3 && (
              <button
                type="button"
                className="primary"
                data-action="landing-complete"
                disabled={busy}
                onClick={() => void handleCompleteOnboarding()}
              >
                {busy ? "正在进入…" : "进入工作台"}
              </button>
            )}
          </div>
        </footer>
      </div>
    </div>
  );
}

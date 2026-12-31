import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  V2HomeStatus,
  V2OnboardingSignInStartResult,
  V2OnboardingStatus,
} from "../shared/types";
import { useIme } from "./ime";
import { describeOnboardingError, planLocalHomeSave } from "./onboardingState";

export interface LandingFlowProps {
  open: boolean;
  modalSessionId: number;
  /** Whether the user can dismiss Landing back to the workbench without completing (e.g. reopened from Settings). */
  canDismiss: boolean;
  /** Optional explicit starting step when returning to Landing (e.g. from Import Wizard). */
  initialStep?: 1 | 2 | 3;
  onboarding: V2OnboardingStatus | null;
  homeStatus: V2HomeStatus | null;
  reduceMotion: boolean;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
  onOnboardingChange: (next: V2OnboardingStatus) => void;
  onOnboardingProbesMerge: (probed: V2OnboardingStatus, expectedEpoch: number) => void;
  getOnboardingEpoch: () => number;
  onRefreshHome: () => Promise<V2HomeStatus | null>;
  onRefreshOnboardingAndHome: () => Promise<void>;
  onAddProject: () => Promise<void>;
  onOpenImportWizard?: () => void;
  onComplete: (sessionId: number) => void;
  onDismiss: (sessionId: number) => void;
  onStatus: (text: string) => void;
}

const STEP_META = [
  { step: 1 as const, label: "登录账号" },
  { step: 2 as const, label: "打开项目" },
  { step: 3 as const, label: "开始使用" },
];

function describeServiceEndpoint(url: string | null | undefined, loopback?: boolean): string {
  const raw = (url ?? "").trim();
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    return loopback && parsed.protocol === "http:" ? `${parsed.origin} 本地调试` : parsed.origin;
  } catch {
    return raw;
  }
}

export function LandingFlow({
  open,
  modalSessionId,
  canDismiss,
  initialStep,
  onboarding,
  homeStatus,
  reduceMotion,
  hasHostApproval = false,
  onJumpToHostBar,
  onOnboardingChange,
  onOnboardingProbesMerge: _onOnboardingProbesMerge,
  getOnboardingEpoch: _getOnboardingEpoch,
  onRefreshHome,
  onRefreshOnboardingAndHome,
  onAddProject,
  onOpenImportWizard,
  onComplete,
  onDismiss,
  onStatus,
}: LandingFlowProps) {
  const isLegacyRemoteOnLocal =
    onboarding?.home_mode === "remote_self_hosted_home" &&
    homeStatus?.daemon_role_mode !== "paired-remote";

  const [step, setStep] = useState<1 | 2 | 3>(() => {
    if (initialStep) return initialStep;
    if (isLegacyRemoteOnLocal) return 2;
    const raw = onboarding?.current_step ?? 1;
    return raw >= 3 ? 3 : raw === 2 ? 2 : 1;
  });
  const legacyRecoverySnappedRef = useRef(isLegacyRemoteOnLocal);
  useEffect(() => {
    if (open && !initialStep && isLegacyRemoteOnLocal && !legacyRecoverySnappedRef.current) {
      legacyRecoverySnappedRef.current = true;
      setStep(2);
    }
  }, [open, initialStep, isLegacyRemoteOnLocal]);
  const [closing, setClosing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ summary: string; detail: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [deviceWarning, setDeviceWarning] = useState<string | null>(null);

  // Step 1: Account sign-in (strictly isolated per modalSessionId and attempt epoch)
  const [authMethod, setAuthMethod] = useState<"email" | "oauth">("email");
  const [reloginRequested, setReloginRequested] = useState(false);
  const [email, setEmail] = useState("");
  const [oauthProvider, setOauthProvider] = useState("github");
  const [customServiceOpen, setCustomServiceOpen] = useState(false);
  const [customServiceUrl, setCustomServiceUrl] = useState("");
  const [customServiceLoopback, setCustomServiceLoopback] = useState(false);
  const [signInAttempt, setSignInAttempt] = useState<V2OnboardingSignInStartResult | null>(null);
  const [emailCode, setEmailCode] = useState("");
  const [callbackUrl, setCallbackUrl] = useState("");

  const ime = useIme();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeTimerRef = useRef(0);
  const mountedRef = useRef(true);
  // Separate operation busy ownership from sign-in attempt cancellation so successful login
  // completion or mid-flight method/service switches never strand `busy=true`.
  const busyOpRef = useRef(0);
  const signInGenRef = useRef(0);
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  const beginBusyOp = useCallback((): number => {
    const op = ++busyOpRef.current;
    setBusy(true);
    return op;
  }, []);

  const endBusyOp = useCallback((op: number) => {
    if (mountedRef.current && busyOpRef.current === op) {
      setBusy(false);
    }
  }, []);

  const clearStep1Sensitive = useCallback(
    (clearCustomService = false, releaseBusy = false) => {
      signInGenRef.current += 1;
      setSignInAttempt(null);
      setEmailCode("");
      setCallbackUrl("");
      if (clearCustomService) {
        setCustomServiceOpen(false);
        setCustomServiceUrl("");
        setCustomServiceLoopback(false);
      }
      if (releaseBusy) {
        busyOpRef.current += 1;
        setBusy(false);
      }
    },
    []
  );

  const reportError = useCallback((summary: string, err: unknown) => {
    const detail = describeOnboardingError(err);
    setNotice(null);
    setError({ summary, detail });
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      busyOpRef.current += 1;
      signInGenRef.current += 1;
      window.clearTimeout(closeTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const meta = STEP_META.find((m) => m.step === step);
    if (meta) {
      onStatusRef.current(`引导 ${meta.step}/3 · ${meta.label}`);
    }
  }, [open, step]);

  const finishWithMotion = useCallback(
    (cb: (sessionId: number) => void) => {
      clearStep1Sensitive(true);
      window.clearTimeout(closeTimerRef.current);
      if (reduceMotion) {
        cb(modalSessionId);
        return;
      }
      setClosing(true);
      closeTimerRef.current = window.setTimeout(() => {
        if (!mountedRef.current) return;
        setClosing(false);
        cb(modalSessionId);
      }, 280);
    },
    [clearStep1Sensitive, modalSessionId, reduceMotion]
  );

  // Focus & keyboard trap (keeps `.host-stack` reachable via F6)
  useEffect(() => {
    if (!open) {
      window.clearTimeout(closeTimerRef.current);
      setClosing(false);
      return;
    }
    requestAnimationFrame(() => {
      dialogRef.current?.focus();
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

  const accountService = onboarding?.account_service ?? {
    configured: false,
    service: null,
    methods: [],
  };
  const availableMethods = accountService.methods ?? [];
  const canSignIn =
    accountService.configured || (customServiceOpen && customServiceUrl.trim().length > 0);

  const effectiveServiceTarget = useMemo(() => {
    if (customServiceOpen && customServiceUrl.trim()) {
      return describeServiceEndpoint(customServiceUrl, customServiceLoopback);
    }
    if (accountService.configured && accountService.service?.kind === "http") {
      return describeServiceEndpoint(
        accountService.service.url,
        accountService.service.allow_insecure_loopback
      );
    }
    if (accountService.configured && accountService.service?.kind === "local_directory") {
      return "本地测试目录";
    }
    return "";
  }, [accountService, customServiceLoopback, customServiceOpen, customServiceUrl]);

  const handleToggleCustomService = () => {
    setError(null);
    setNotice(null);
    if (customServiceOpen) {
      clearStep1Sensitive(true, true);
    } else {
      clearStep1Sensitive(false, true);
      setCustomServiceOpen(true);
    }
  };

  const handleSignInStart = async () => {
    const gen = ++signInGenRef.current;
    const op = beginBusyOp();
    setError(null);
    setNotice(null);
    setDeviceWarning(null);
    setSignInAttempt(null);
    setEmailCode("");
    setCallbackUrl("");
    try {
      const useCustom = customServiceOpen && customServiceUrl.trim().length > 0;
      const svc = useCustom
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
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      setSignInAttempt(res);
      if (res.method === "oauth") {
        // Main process opens ONLY the validated daemon URL bound to this attempt_id.
        await window.wovra.v2OnboardingOpenAuthorizeUrl(res.attempt_id);
        if (!mountedRef.current || gen !== signInGenRef.current) return;
        setNotice("已在浏览器打开授权页，完成后请粘贴回调地址");
      } else {
        const delivery = res.delivery ?? {};
        if (delivery.channel === "local_file" && typeof delivery.path === "string") {
          setNotice(`验证码已写入 ${delivery.path}`);
        } else {
          setNotice("验证码已发送，请输入验证码");
        }
      }
    } catch (err) {
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      reportError("无法发起登录", err);
    } finally {
      endBusyOp(op);
    }
  };

  const handleSignInComplete = async () => {
    if (!signInAttempt) return;
    const gen = signInGenRef.current;
    const op = beginBusyOp();
    const attempt = signInAttempt;
    setError(null);
    setNotice(null);
    setDeviceWarning(null);
    try {
      const next = await window.wovra.v2OnboardingSignInComplete(
        attempt.method === "email"
          ? { attempt_id: attempt.attempt_id, code: emailCode.trim() }
          : { attempt_id: attempt.attempt_id, callback_url: callbackUrl.trim() }
      );
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      onOnboardingChange(next);
      clearStep1Sensitive(true, false);
      setReloginRequested(false);
      if (next.device_registered === false) {
        const why = next.device_error ? describeOnboardingError(next.device_error) : "设备登记未完成";
        setDeviceWarning(`已登录，设备登记将自动重试：${why}`);
      } else {
        setNotice(null);
        setStep(2);
      }
    } catch (err) {
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      reportError("登录验证失败", err);
    } finally {
      endBusyOp(op);
    }
  };

  const handleRefreshDeviceRegistration = async () => {
    const op = beginBusyOp();
    setError(null);
    try {
      await onRefreshOnboardingAndHome();
      const page = await window.wovra.v2HomeDevices({ offset: 0 });
      if (!mountedRef.current) return;
      const selfSources = page.known_from[page.this_device_id] ?? [];
      if (!page.account_error && selfSources.includes("account")) {
        setDeviceWarning(null);
        setError(null);
        setNotice("设备已完成登记");
      } else {
        const detail = page.account_error
          ? describeOnboardingError(page.account_error)
          : "设备登记仍在进行中";
        setDeviceWarning(detail);
      }
    } catch (err) {
      if (!mountedRef.current) return;
      reportError("刷新设备状态失败", err);
    } finally {
      endBusyOp(op);
    }
  };

  const ensureLocalReady = useCallback(async (): Promise<V2OnboardingStatus | null> => {
    let current = onboarding;
    if (!current || current.auth_mode === "uninitialized") {
      current = await window.wovra.v2OnboardingSkipLocal({ continue_setup: true });
      if (!mountedRef.current) return null;
      onOnboardingChange(current);
    }
    const needsLocalMode =
      homeStatus?.daemon_role_mode !== "paired-remote" &&
      (!current.home_mode || current.home_mode === "remote_self_hosted_home");
    if (needsLocalMode) {
      const plan = planLocalHomeSave({
        currentHomeStatus: homeStatus,
        lanAccess: homeStatus?.lan_access ?? false,
        relayIntent: "unchanged",
        relayUrl: homeStatus?.relay?.url ?? "",
        relayCaPem: "",
        relayLoopback: homeStatus?.relay?.allow_insecure_loopback ?? false,
        relayAutostart: homeStatus?.autostart ?? false,
      });
      current = await window.wovra.v2OnboardingSetHomeMode(plan.setModeInput);
      if (!mountedRef.current) return null;
      onOnboardingChange(current);
      await onRefreshHome();
      if (!mountedRef.current) return null;
    }
    return current;
  }, [homeStatus, onboarding, onOnboardingChange, onRefreshHome]);

  const handleSkipLocal = async (continueSetup: boolean) => {
    clearStep1Sensitive(true, false);
    const gen = signInGenRef.current;
    const op = beginBusyOp();
    setError(null);
    setNotice(null);
    setDeviceWarning(null);
    try {
      const next = await window.wovra.v2OnboardingSkipLocal({ continue_setup: continueSetup });
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      onOnboardingChange(next);
      await onRefreshHome();
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      if (!continueSetup && next.completed) {
        onStatus("已进入工作台");
        finishWithMotion(onComplete);
      } else {
        setStep(2);
      }
    } catch (err) {
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      reportError("跳过失败", err);
    } finally {
      endBusyOp(op);
    }
  };

  const handleContinueStep2 = async () => {
    const op = beginBusyOp();
    setError(null);
    setNotice(null);
    try {
      const current = await ensureLocalReady();
      if (!mountedRef.current || !current) return;
      setStep(3);
    } catch (err) {
      if (!mountedRef.current) return;
      reportError("无法继续", err);
    } finally {
      endBusyOp(op);
    }
  };

  const handleCompleteOnboarding = async () => {
    const op = beginBusyOp();
    setError(null);
    try {
      const ready = await ensureLocalReady();
      if (!mountedRef.current || !ready) return;
      const done = await window.wovra.v2OnboardingComplete();
      if (!mountedRef.current) return;
      onOnboardingChange(done);
      await onRefreshHome();
      if (!mountedRef.current) return;
      onStatus("已进入工作台");
      finishWithMotion(onComplete);
    } catch (err) {
      if (!mountedRef.current) return;
      reportError("无法完成引导", err);
    } finally {
      endBusyOp(op);
    }
  };

  if (!open) return null;

  const accountExpired = onboarding?.account?.session === "expired";
  const showSignInControls = !onboarding?.account || accountExpired || reloginRequested;
  const step1InlineResult = step === 1 && showSignInControls && canSignIn;
  const showCustomServiceEditor = customServiceOpen && !signInAttempt;

  return (
    <div
      className={`landing-overlay ${closing ? "is-closing" : ""}`}
      data-modal="landing"
      data-landing-step={step}
      role="dialog"
      aria-modal="true"
      aria-label="首次使用引导"
    >
      <div ref={dialogRef} className="landing-card" tabIndex={-1}>
        <header className="landing-head">
          <div className="landing-brand">
            <svg className="brand-mark" viewBox="0 0 22 22" aria-hidden="true">
              <rect width="22" height="22" rx="6.5" />
              <path d="M5.5 7.5 8.25 14.5 11 8.75l2.75 5.75 2.75-7" />
            </svg>
            <strong>Wovra</strong>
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
                    setNotice(null);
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
                待批准
              </button>
            )}
            {canDismiss && (
              <button
                type="button"
                className="icon-button"
                data-action="close-landing"
                aria-label="关闭引导"
                title="关闭引导"
                onClick={() => finishWithMotion(onDismiss)}
              >
                <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                  <path d="m4.5 4.5 7 7m0-7-7 7" />
                </svg>
              </button>
            )}
          </div>
        </header>

        <div className="landing-body wv-scrollable">
          {onboarding?.session_cleanup_pending && (
            <div className="landing-banner warn" role="status" data-landing-cleanup="true">
              正在清理旧登录凭据
            </div>
          )}
          {deviceWarning && (
            <div className="landing-banner warn" role="status" data-landing-device-warn="true">
              <div>{deviceWarning}</div>
              <div className="landing-offline-actions">
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="landing-retry-device-reg"
                  disabled={busy}
                  onClick={() => void handleRefreshDeviceRegistration()}
                >
                  重试
                </button>
                <button
                  type="button"
                  className="primary v2-xs-btn"
                  onClick={() => {
                    setDeviceWarning(null);
                    setStep(2);
                  }}
                >
                  继续
                </button>
              </div>
            </div>
          )}
          {!step1InlineResult && error && (
            <div className="landing-banner danger" role="alert" data-landing-error="true">
              <div>{error.summary}</div>
              <details>
                <summary>详情</summary>
                <span>{error.detail}</span>
              </details>
            </div>
          )}
          {!step1InlineResult && !error && notice && (
            <div className="landing-banner info" role="status" data-landing-notice="true">
              {notice}
            </div>
          )}

          {/* Step 1: Sign in */}
          {step === 1 && (
            <section className="landing-section" data-step-content="1">
              <div className="landing-hero">
                <h1>登录一个账号</h1>
              </div>

              {onboarding?.account && (
                <div className="landing-account-box" data-landing-signed-in="true">
                  <div className="landing-account-row">
                    <div>
                      <strong>{onboarding.account.display_name || onboarding.account.email}</strong>
                      <div className="v2-muted-note">
                        {onboarding.account.email}
                        {accountExpired ? " · 登录已过期" : ""}
                      </div>
                    </div>
                    <div className="landing-inline-actions">
                      {accountExpired ? (
                        <button
                          type="button"
                          className="primary"
                          data-action="landing-relogin-expired"
                          onClick={() => {
                            setEmail(onboarding.account?.email ?? "");
                            setReloginRequested(true);
                          }}
                        >
                          重新登录
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="primary"
                          onClick={() => setStep(2)}
                        >
                          继续
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {showSignInControls && (
                <div className="landing-panel-card">
                  {!accountService.configured && !signInAttempt && (
                    <div className="landing-custom-toggle-row" data-account-unconfigured="true">
                      <button
                        type="button"
                        data-action="landing-toggle-custom-service"
                        onClick={handleToggleCustomService}
                      >
                        {customServiceOpen ? "取消自定义服务" : "使用自定义账号服务"}
                      </button>
                    </div>
                  )}

                  {showCustomServiceEditor && (
                    <div className="landing-advanced-box">
                      <label>
                        <span>账号服务地址</span>
                        <input
                          type="url"
                          data-input="landing-custom-service-url"
                          value={customServiceUrl}
                          onChange={(e) => {
                            clearStep1Sensitive(false, true);
                            setCustomServiceUrl(e.target.value);
                          }}
                          placeholder="https://accounts.example.com"
                          {...ime.handlers}
                        />
                      </label>
                      <label className="landing-check">
                        <input
                          type="checkbox"
                          data-input="landing-custom-service-loopback"
                          checked={customServiceLoopback}
                          onChange={(e) => {
                            clearStep1Sensitive(false, true);
                            setCustomServiceLoopback(e.target.checked);
                          }}
                        />
                        <span>允许本地回环地址</span>
                      </label>
                    </div>
                  )}

                  {canSignIn && (
                    <div className="landing-auth-form">
                      <div className="landing-auth-bar">
                        <div className="landing-method-tabs" role="tablist" aria-label="登录方式">
                          <button
                            type="button"
                            role="tab"
                            aria-selected={authMethod === "email"}
                            disabled={
                              !customServiceOpen &&
                              accountService.configured &&
                              availableMethods.length > 0 &&
                              !availableMethods.includes("email")
                            }
                            className={authMethod === "email" ? "active" : ""}
                            onClick={() => {
                              setError(null);
                              setNotice(null);
                              clearStep1Sensitive(false, true);
                              setAuthMethod("email");
                            }}
                          >
                            邮箱
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={authMethod === "oauth"}
                            disabled={
                              !customServiceOpen &&
                              accountService.configured &&
                              availableMethods.length > 0 &&
                              !availableMethods.includes("oauth")
                            }
                            className={authMethod === "oauth" ? "active" : ""}
                            onClick={() => {
                              setError(null);
                              setNotice(null);
                              clearStep1Sensitive(false, true);
                              setAuthMethod("oauth");
                            }}
                          >
                            浏览器
                          </button>
                        </div>

                        {signInAttempt ? (
                          <div className="landing-attempt-target-row">
                            {effectiveServiceTarget && (
                              <span
                                className="landing-attempt-target"
                                data-landing-auth-target={effectiveServiceTarget}
                              >
                                <code>{effectiveServiceTarget}</code>
                                {signInAttempt.method === "email" && email.trim() && (
                                  <span> · {email.trim()}</span>
                                )}
                              </span>
                            )}
                            <button
                              type="button"
                              className="ghost v2-xs-btn"
                              data-action="landing-edit-signin"
                              disabled={busy}
                              onClick={() => {
                                setError(null);
                                setNotice(null);
                                clearStep1Sensitive(false, true);
                              }}
                            >
                              修改
                            </button>
                          </div>
                        ) : (
                          !customServiceOpen &&
                          effectiveServiceTarget && (
                            <div
                              className="v2-muted-note landing-attempt-target"
                              data-landing-auth-target={effectiveServiceTarget}
                            >
                              <code>{effectiveServiceTarget}</code>
                            </div>
                          )
                        )}
                      </div>

                      {!signInAttempt &&
                        (authMethod === "email" ? (
                          <div className="landing-inline-form">
                            <input
                              type="email"
                              data-input="landing-email"
                              value={email}
                              onChange={(e) => setEmail(e.target.value)}
                              placeholder="name@example.com"
                              aria-label="邮箱地址"
                              {...ime.handlers}
                            />
                            <button
                              type="button"
                              className="primary"
                              data-action="landing-signin-start"
                              disabled={busy || !email.trim()}
                              onClick={() => void handleSignInStart()}
                            >
                              发送验证码
                            </button>
                          </div>
                        ) : (
                          <div className="landing-inline-form">
                            <select
                              aria-label="登录方式"
                              value={oauthProvider}
                              onChange={(e) => setOauthProvider(e.target.value)}
                            >
                              <option value="github">GitHub</option>
                              <option value="google">Google</option>
                            </select>
                            <button
                              type="button"
                              className="primary"
                              data-action="landing-signin-start"
                              disabled={busy}
                              onClick={() => void handleSignInStart()}
                            >
                              浏览器登录
                            </button>
                          </div>
                        ))}

                      {signInAttempt && (
                        <div className="landing-verify-box" data-landing-attempt={signInAttempt.attempt_id}>
                          {signInAttempt.method === "email" ? (
                            <div className="landing-inline-form">
                              <input
                                type="text"
                                data-input="landing-email-code"
                                value={emailCode}
                                onChange={(e) => setEmailCode(e.target.value)}
                                placeholder="验证码"
                                aria-label="验证码"
                                {...ime.handlers}
                              />
                              <button
                                type="button"
                                className="primary"
                                data-action="landing-signin-complete"
                                disabled={busy || !emailCode.trim()}
                                onClick={() => void handleSignInComplete()}
                              >
                                验证并登录
                              </button>
                            </div>
                          ) : (
                            <div className="landing-inline-form">
                              <input
                                type="text"
                                data-input="landing-callback-url"
                                value={callbackUrl}
                                onChange={(e) => setCallbackUrl(e.target.value)}
                                placeholder="粘贴回调地址"
                                aria-label="回调地址"
                                {...ime.handlers}
                              />
                              <button
                                type="button"
                                className="primary"
                                data-action="landing-signin-complete"
                                disabled={busy || !callbackUrl.trim()}
                                onClick={() => void handleSignInComplete()}
                              >
                                完成登录
                              </button>
                            </div>
                          )}
                        </div>
                      )}

                      {error && (
                        <div className="landing-banner danger" role="alert" data-landing-error="true">
                          <div>{error.summary}</div>
                          <details>
                            <summary>详情</summary>
                            <span>{error.detail}</span>
                          </details>
                        </div>
                      )}
                      {!error && notice && (
                        <div className="landing-banner info" role="status" data-landing-notice="true">
                          {notice}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </section>
          )}

          {/* Step 2: Open a project */}
          {step === 2 && (
            <section className="landing-section" data-step-content="2">
              <div className="landing-hero">
                <h1>打开一个项目</h1>
              </div>

              {isLegacyRemoteOnLocal && (
                <div className="v2-muted-note" data-landing-local-recovery="true">
                  对话将保存在这台电脑上
                </div>
              )}

              <div className="landing-panel-card landing-action-card">
                <div className="landing-quickstart-actions">
                  <button
                    type="button"
                    className="primary"
                    data-action="landing-open-project"
                    disabled={busy}
                    onClick={() => void onAddProject()}
                  >
                    打开项目
                  </button>
                  {onOpenImportWizard && (
                    <button
                      type="button"
                      data-action="landing-open-import"
                      disabled={busy}
                      onClick={() => onOpenImportWizard()}
                    >
                      导入历史对话
                    </button>
                  )}
                </div>
              </div>
            </section>
          )}

          {/* Step 3: Start */}
          {step === 3 && (
            <section className="landing-section" data-step-content="3">
              <div className="landing-hero">
                <h1>准备就绪</h1>
              </div>

              <div className="landing-panel-card landing-action-card">
                <div className="landing-quickstart-actions">
                  <button
                    type="button"
                    data-action="landing-open-project"
                    disabled={busy}
                    onClick={() => void onAddProject()}
                  >
                    打开项目
                  </button>
                  {onOpenImportWizard && (
                    <button
                      type="button"
                      data-action="landing-open-import"
                      disabled={busy}
                      onClick={() => onOpenImportWizard()}
                    >
                      导入历史对话
                    </button>
                  )}
                </div>
              </div>
            </section>
          )}
        </div>

        <footer className="landing-foot">
          <div className="landing-foot-right">
            {step === 1 && (
              <button
                type="button"
                className={canSignIn ? "ghost" : "primary"}
                data-action="landing-skip-local"
                disabled={busy}
                onClick={() => void handleSkipLocal(true)}
              >
                跳过登录
              </button>
            )}
            {step === 2 && (
              <button
                type="button"
                className="ghost"
                data-action="landing-save-home-mode"
                disabled={busy}
                onClick={() => void handleContinueStep2()}
              >
                {busy ? "处理中" : "继续"}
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
                {busy ? "进入中" : "开始使用"}
              </button>
            )}
          </div>
          <div className="landing-foot-left">
            {step === 1 && (
              <button
                type="button"
                className="ghost"
                data-action="landing-go-offline"
                disabled={busy}
                onClick={() => void handleSkipLocal(false)}
              >
                跳过引导
              </button>
            )}
            {step > 1 && (
              <button
                type="button"
                className="ghost"
                disabled={busy}
                onClick={() => {
                  setError(null);
                  setNotice(null);
                  setStep((s) => (s === 3 ? 2 : 1));
                }}
              >
                上一步
              </button>
            )}
          </div>
        </footer>
      </div>
    </div>
  );
}

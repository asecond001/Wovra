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
  applyParsedRemoteOffer,
  describeOnboardingError,
  formatSecurityCode,
  parsePairingOfferPayload,
  pickInitialHomeMode,
  planLocalHomeSave,
  type LocalRelayIntent,
} from "./onboardingState";

export interface LandingFlowProps {
  open: boolean;
  modalSessionId: number;
  /** Whether the user can dismiss Landing back to the workbench without completing (e.g. reopened from Settings). */
  canDismiss: boolean;
  onboarding: V2OnboardingStatus | null;
  homeStatus: V2HomeStatus | null;
  reduceMotion: boolean;
  hasHostApproval?: boolean;
  onJumpToHostBar?: () => void;
  onOnboardingChange: (next: V2OnboardingStatus) => void;
  onOnboardingProbesMerge: (probed: V2OnboardingStatus, expectedEpoch: number) => void;
  getOnboardingEpoch: () => number;
  onHomeStatusChange: (next: V2HomeStatus) => void;
  onAddProject: () => Promise<void>;
  /** Reserved Phase 5 callback slot for opening the multi-source Import Wizard. */
  onOpenImportWizard?: () => void;
  onComplete: (sessionId: number) => void;
  onDismiss: (sessionId: number) => void;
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
      unavailable_reason:
        homeStatus?.daemon_role_mode === "paired-remote"
          ? "当前守护进程以 paired-remote 角色启动，无法作为本机 Home"
          : null,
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
      return "需以 paired-remote 角色及独立状态目录重启后激活";
    case "needs_pairing":
      return "需先完成 6 位数字配对确认";
    case "revoked":
      return "设备已被远端 Home 吊销";
    case "unavailable":
      return "当前不可用";
    default:
      return "尚未选择";
  }
}

function describeServiceEndpoint(url: string | null | undefined, loopback?: boolean): string {
  const raw = (url ?? "").trim();
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    return loopback && parsed.protocol === "http:"
      ? `${parsed.origin}（本地回环调试）`
      : parsed.origin;
  } catch {
    return raw;
  }
}

export function LandingFlow({
  open,
  modalSessionId,
  canDismiss,
  onboarding,
  homeStatus,
  reduceMotion,
  hasHostApproval = false,
  onJumpToHostBar,
  onOnboardingChange,
  onOnboardingProbesMerge,
  getOnboardingEpoch,
  onHomeStatusChange,
  onAddProject,
  onOpenImportWizard,
  onComplete,
  onDismiss,
  onStatus,
}: LandingFlowProps) {
  const initialChoices = useMemo(
    () =>
      onboarding?.home_modes && onboarding.home_modes.length > 0
        ? onboarding.home_modes
        : defaultHomeChoices(homeStatus),
    [onboarding?.home_modes, homeStatus]
  );

  const [step, setStep] = useState<1 | 2 | 3>(() => {
    const raw = onboarding?.current_step ?? 1;
    return raw >= 3 ? 3 : raw === 2 ? 2 : 1;
  });
  const [closing, setClosing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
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

  // Step 2: Home & Zero-Trust Blind Relay selection
  const [selectedMode, setSelectedMode] = useState<V2HomeMode>(() =>
    pickInitialHomeMode(onboarding, initialChoices)
  );
  const [lanAccess, setLanAccess] = useState<boolean>(homeStatus?.lan_access ?? false);
  const [relayIntent, setRelayIntent] = useState<LocalRelayIntent>("unchanged");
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
  const [remoteLoopback, setRemoteLoopback] = useState<boolean>(
    homeStatus?.remote?.target.allow_insecure_loopback ?? false
  );
  const [remoteRelayCaPem, setRemoteRelayCaPem] = useState<string>(
    homeStatus?.remote?.target.relay_ca_pem ?? ""
  );
  const [remoteNeedsDeviceId, setRemoteNeedsDeviceId] = useState(false);
  const [cloudConsent, setCloudConsent] = useState(false);

  // Step 3: Local CLI & import probes
  const [probing, setProbing] = useState(false);

  const ime = useIme();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeTimerRef = useRef(0);
  const mountedRef = useRef(true);
  const signInGenRef = useRef(0);
  const probeGenRef = useRef(0);
  const step2DirtyRef = useRef(false);

  const onOnboardingProbesMergeRef = useRef(onOnboardingProbesMerge);
  onOnboardingProbesMergeRef.current = onOnboardingProbesMerge;
  const getOnboardingEpochRef = useRef(getOnboardingEpoch);
  getOnboardingEpochRef.current = getOnboardingEpoch;
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  const clearStep1Sensitive = useCallback((clearCustomService = false) => {
    signInGenRef.current += 1;
    setSignInAttempt(null);
    setEmailCode("");
    setCallbackUrl("");
    if (clearCustomService) {
      setCustomServiceOpen(false);
      setCustomServiceUrl("");
      setCustomServiceLoopback(false);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      signInGenRef.current += 1;
      probeGenRef.current += 1;
      window.clearTimeout(closeTimerRef.current);
    };
  }, []);

  // Update status strip cleanly on step change (fixes stale "正在打开引导页" notice across steps)
  useEffect(() => {
    if (!open) return;
    const meta = STEP_META.find((m) => m.step === step);
    if (meta) {
      onStatusRef.current(`引导步骤 ${meta.step}/3 · ${meta.label}`);
    }
  }, [open, step]);

  // Only sync Step 2 fields from backend refreshes if the user has NOT started editing Step 2!
  useEffect(() => {
    if (!open || step2DirtyRef.current) return;
    setSelectedMode(pickInitialHomeMode(onboarding, initialChoices));
  }, [open, onboarding, initialChoices]);

  useEffect(() => {
    if (!open || !homeStatus || step2DirtyRef.current) return;
    setLanAccess(homeStatus.lan_access);
    setRelayUrl(homeStatus.relay?.url ?? "");
    setRelayLoopback(homeStatus.relay?.allow_insecure_loopback ?? false);
    setRelayAutostart(homeStatus.autostart);
    setRelayIntent("unchanged");
    if (homeStatus.remote?.target) {
      const t = homeStatus.remote.target;
      setRemoteDeviceId(t.device_id);
      setRemoteCertFp(t.home_cert_fp);
      setRemoteLanAddr(t.lan_addr ?? "");
      setRemoteRelayUrl(t.relay_url ?? "");
      setRemoteDisplayName(t.display_name ?? "");
      setRemoteLoopback(Boolean(t.allow_insecure_loopback));
      setRemoteRelayCaPem(t.relay_ca_pem ?? "");
    }
  }, [open, homeStatus]);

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

  // Focus & keyboard trap (keeps `.host-stack` reachable via F6!)
  useEffect(() => {
    if (!open) {
      window.clearTimeout(closeTimerRef.current);
      setClosing(false);
      return;
    }
    requestAnimationFrame(() => {
      const firstBtn = dialogRef.current?.querySelector<HTMLElement>(
        "button:not(:disabled), input:not(:disabled)"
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

  // Step 3 probe loader: ONLY merges probe fields into current state if epoch didn't change
  const loadProbes = useCallback(async () => {
    const gen = ++probeGenRef.current;
    const expectedEpoch = getOnboardingEpochRef.current();
    setProbing(true);
    try {
      const fresh = await window.wovra.v2OnboardingStatus({ include_probes: true });
      if (!mountedRef.current || gen !== probeGenRef.current) return;
      onOnboardingProbesMergeRef.current(fresh, expectedEpoch);
    } catch (err) {
      if (!mountedRef.current || gen !== probeGenRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current && gen === probeGenRef.current) {
        setProbing(false);
      }
    }
  }, []);

  useEffect(() => {
    if (open && step === 3) {
      void loadProbes();
    }
  }, [open, step, loadProbes]);

  const homeChoices = initialChoices;
  const selectedChoice = useMemo(
    () => homeChoices.find((c) => c.home_mode === selectedMode) ?? null,
    [homeChoices, selectedMode]
  );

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
      return "本地测试账号目录（local_directory）";
    }
    return "";
  }, [accountService, customServiceLoopback, customServiceOpen, customServiceUrl]);

  const handleToggleCustomService = () => {
    setError(null);
    setNotice(null);
    if (customServiceOpen) {
      // Collapsing custom service immediately wipes endpoint, loopback consent & active attempt
      clearStep1Sensitive(true);
    } else {
      clearStep1Sensitive(false);
      setCustomServiceOpen(true);
    }
  };

  const handleSignInStart = async () => {
    const gen = ++signInGenRef.current;
    setBusy(true);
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
        // Main process opens ONLY the validated daemon URL bound to this attempt_id!
        await window.wovra.v2OnboardingOpenAuthorizeUrl(res.attempt_id);
        if (!mountedRef.current || gen !== signInGenRef.current) return;
        setNotice("已在系统浏览器打开授权页，完成后请粘贴回调链接以完成验证。");
      } else {
        const delivery = res.delivery ?? {};
        if (delivery.channel === "local_file" && typeof delivery.path === "string") {
          setNotice(`验证码已写入本地投递文件：${delivery.path}，请读取后输入完成登录。`);
        } else {
          setNotice("验证码已发送，请输入收到的验证码完成登录。");
        }
      }
    } catch (err) {
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current && gen === signInGenRef.current) {
        setBusy(false);
      }
    }
  };

  const handleSignInComplete = async () => {
    if (!signInAttempt) return;
    const gen = signInGenRef.current;
    const attempt = signInAttempt;
    setBusy(true);
    setError(null);
    setDeviceWarning(null);
    try {
      const next = await window.wovra.v2OnboardingSignInComplete(
        attempt.method === "email"
          ? { attempt_id: attempt.attempt_id, code: emailCode.trim() }
          : { attempt_id: attempt.attempt_id, callback_url: callbackUrl.trim() }
      );
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      onOnboardingChange(next);
      clearStep1Sensitive(true);
      setReloginRequested(false);
      if (next.device_registered === false) {
        const why = next.device_error ? describeOnboardingError(next.device_error) : "设备目录登记未成功";
        setDeviceWarning(`账号已登录，但本机设备登记到账号目录失败：${why}`);
      } else {
        setNotice("账号登录成功，凭据已写入系统安全存储。");
        setStep(2);
      }
    } catch (err) {
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current && gen === signInGenRef.current) {
        setBusy(false);
      }
    }
  };

  const handleRetryDeviceRegistration = async () => {
    setBusy(true);
    setError(null);
    try {
      const [freshOb, freshHome] = await Promise.all([
        window.wovra.v2OnboardingStatus({ include_probes: false }),
        window.wovra.v2HomeStatus().catch(() => null),
      ]);
      if (!mountedRef.current) return;
      onOnboardingChange(freshOb);
      if (freshHome) onHomeStatusChange(freshHome);
      await window.wovra.v2HomeDevices({ offset: 0 }).catch(() => null);
      setDeviceWarning(null);
      setNotice("已重新刷新账号与设备目录状态，可继续配置 Home。");
    } catch (err) {
      if (!mountedRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleSkipLocal = async (continueSetup: boolean) => {
    clearStep1Sensitive(true);
    const gen = signInGenRef.current;
    setBusy(true);
    setError(null);
    setNotice(null);
    setDeviceWarning(null);
    try {
      const next = await window.wovra.v2OnboardingSkipLocal({ continue_setup: continueSetup });
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      onOnboardingChange(next);
      const hs = await window.wovra.v2HomeStatus().catch(() => null);
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      if (hs) onHomeStatusChange(hs);
      if (!continueSetup && next.completed) {
        onStatus("已断开外部中继/远端并进入纯本地离线模式");
        finishWithMotion(onComplete);
      } else if (!continueSetup) {
        setNotice("已断开外部连接；当前角色需选择或配对远端 Home 后进入工作台。");
        setStep(2);
      } else {
        setNotice("已跳过账号登录，可在下方继续配置本机 Home、局域网或盲中继。");
        setStep(2);
      }
    } catch (err) {
      if (!mountedRef.current || gen !== signInGenRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current && gen === signInGenRef.current) {
        setBusy(false);
      }
    }
  };

  const handleParsePairingOffer = () => {
    setError(null);
    const parsed = parsePairingOfferPayload(pairingOfferPaste);
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }
    step2DirtyRef.current = true;
    const replaced = applyParsedRemoteOffer(parsed.data, homeStatus?.remote?.target);
    setRemoteDeviceId(replaced.deviceId);
    setRemoteDisplayName(replaced.displayName);
    setRemoteCertFp(replaced.homeCertFp);
    setRemoteLanAddr(replaced.lanAddr);
    setRemoteRelayUrl(replaced.relayUrl);
    setRemoteLoopback(replaced.allowInsecureLoopback);
    setRemoteRelayCaPem(replaced.relayCaPem);
    setRemoteNeedsDeviceId(parsed.data.requiresDeviceId);
    if (parsed.data.requiresDeviceId) {
      setNotice(
        `已解析裸 v2 二维码（5 组证书核验码：${parsed.data.securityCode}），请手动填写远端 Home 设备 ID 后再保存。`
      );
    } else {
      setNotice(
        `已解析配对载荷并替换远端目标，请核对 5 组证书核验码（20 位十六进制）：${parsed.data.securityCode}`
      );
    }
  };

  const handleApplyHomeMode = async () => {
    if (selectedChoice && !selectedChoice.available) {
      setError(
        selectedChoice.unavailable_reason
          ? describeOnboardingError(selectedChoice.unavailable_reason)
          : "当前角色或环境不支持所选 Home 模式"
      );
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      // Ensure auth_mode is initialized if user jumped directly to Step 2
      if (!onboarding || onboarding.auth_mode === "uninitialized") {
        const skipped = await window.wovra.v2OnboardingSkipLocal({ continue_setup: true });
        if (!mountedRef.current) return;
        onOnboardingChange(skipped);
      }

      if (selectedMode === "local_embedded_home") {
        const plan = planLocalHomeSave({
          currentHomeStatus: homeStatus,
          lanAccess,
          relayIntent,
          relayUrl,
          relayCaPem,
          relayLoopback,
          relayAutostart,
        });

        let relayConfiguredBefore = false;
        if (plan.configureBeforeSetMode && plan.relayInput) {
          const preHome = await window.wovra.v2HomeConfigureRelay(plan.relayInput);
          if (!mountedRef.current) return;
          onHomeStatusChange(preHome);
          relayConfiguredBefore = true;
        }

        let nextOb: V2OnboardingStatus;
        try {
          nextOb = await window.wovra.v2OnboardingSetHomeMode(plan.setModeInput);
        } catch (setModeErr) {
          if (relayConfiguredBefore && plan.rollbackRelayInput) {
            const rolled = await window.wovra
              .v2HomeConfigureRelay(plan.rollbackRelayInput)
              .catch(() => null);
            if (mountedRef.current && rolled) onHomeStatusChange(rolled);
          }
          throw setModeErr;
        }
        if (!mountedRef.current) return;
        onOnboardingChange(nextOb);

        if (!plan.configureBeforeSetMode && plan.relayInput) {
          const postHome = await window.wovra.v2HomeConfigureRelay(plan.relayInput);
          if (!mountedRef.current) return;
          onHomeStatusChange(postHome);
        } else {
          const freshHome = await window.wovra.v2HomeStatus().catch(() => null);
          if (!mountedRef.current) return;
          if (freshHome) onHomeStatusChange(freshHome);
        }

        step2DirtyRef.current = false;
        setRelayIntent("unchanged");
        setNotice("已应用本机 Home 配置。");
        setStep(3);
      } else if (selectedMode === "remote_self_hosted_home") {
        const trimmedDeviceId = remoteDeviceId.trim();
        if (!trimmedDeviceId) {
          setError("请填写远端 Home 设备 ID（裸 v2 二维码不包含设备名称/ID）");
          return;
        }
        const trimmedFp = remoteCertFp.trim().toLowerCase();
        const trimmedRelay = remoteRelayUrl.trim();
        const savedTarget = homeStatus?.remote?.target ?? null;
        const sameSavedTarget =
          Boolean(savedTarget) &&
          savedTarget!.home_cert_fp.trim().toLowerCase() === trimmedFp &&
          (savedTarget!.relay_url ?? "") === trimmedRelay;
        const effectiveCaPem =
          remoteRelayCaPem.trim() ||
          (sameSavedTarget ? (savedTarget?.relay_ca_pem ?? "").trim() : "");

        const nextOb = await window.wovra.v2OnboardingSetHomeMode({
          home_mode: "remote_self_hosted_home",
          remote: {
            device_id: trimmedDeviceId,
            ...(remoteDisplayName.trim() ? { display_name: remoteDisplayName.trim() } : {}),
            ...(remoteLanAddr.trim() ? { lan_addr: remoteLanAddr.trim() } : {}),
            ...(trimmedRelay ? { relay_url: trimmedRelay } : {}),
            ...(effectiveCaPem ? { relay_ca_pem: effectiveCaPem } : {}),
            allow_insecure_loopback: remoteLoopback,
            home_cert_fp: trimmedFp,
          },
        });
        if (!mountedRef.current) return;
        onOnboardingChange(nextOb);
        const nextHome = await window.wovra.v2HomeStatus().catch(() => null);
        if (!mountedRef.current) return;
        if (nextHome) onHomeStatusChange(nextHome);
        step2DirtyRef.current = false;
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
        if (!mountedRef.current) return;
        onOnboardingChange(nextOb);
        step2DirtyRef.current = false;
        setStep(3);
      }
    } catch (err) {
      if (!mountedRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleCompleteOnboarding = async () => {
    setBusy(true);
    setError(null);
    try {
      const done = await window.wovra.v2OnboardingComplete();
      if (!mountedRef.current) return;
      onOnboardingChange(done);
      const hs = await window.wovra.v2HomeStatus().catch(() => null);
      if (!mountedRef.current) return;
      if (hs) onHomeStatusChange(hs);
      onStatus("欢迎使用 Wovra，已进入工作台");
      finishWithMotion(onComplete);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(describeOnboardingError(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const remoteSecurityCode = useMemo(() => formatSecurityCode(remoteCertFp), [remoteCertFp]);

  if (!open) return null;

  const providers = onboarding?.providers ?? [];
  const importSources = onboarding?.import_sources?.sources ?? [];
  const totalImportEntries = importSources.reduce((sum, s) => sum + (s.entries ?? 0), 0);
  const accountExpired = onboarding?.account?.session === "expired";
  const showSignInControls = !onboarding?.account || accountExpired || reloginRequested;

  return (
    <div
      className={`landing-overlay ${closing ? "is-closing" : ""}`}
      data-modal="landing"
      data-landing-step={step}
      role="dialog"
      aria-modal="true"
      aria-label="Wovra 初始引导"
    >
      <div ref={dialogRef} className="landing-card">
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
          {deviceWarning && (
            <div className="landing-banner warn" role="status" data-landing-device-warn="true">
              <div>{deviceWarning}</div>
              <div className="landing-offline-actions">
                <button
                  type="button"
                  className="ghost v2-xs-btn"
                  data-action="landing-retry-device-reg"
                  disabled={busy}
                  onClick={() => void handleRetryDeviceRegistration()}
                >
                  刷新并重试设备登记
                </button>
                <button
                  type="button"
                  className="primary v2-xs-btn"
                  onClick={() => {
                    setDeviceWarning(null);
                    setStep(2);
                  }}
                >
                  继续下一步 →
                </button>
              </div>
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

          {/* STEP 1: Welcome & Sign-in / Offline Skip */}
          {step === 1 && (
            <section className="landing-section" data-step-content="1">
              <div className="landing-hero">
                <h1>欢迎使用 Wovra</h1>
                <p>
                  对话即工作流：本机强一致执行、跨设备端到端加密同步、自由切换 Claude / Codex / Antigravity。可登录账号发现设备，或零外部依赖纯本地工作。
                </p>
              </div>

              {onboarding?.account && (
                <div className="landing-account-box" data-landing-signed-in="true">
                  <div className="landing-account-row">
                    <div>
                      <strong>
                        {accountExpired ? "账号会话已过期" : "已登录账号"}：
                        {onboarding.account.display_name || onboarding.account.email}
                      </strong>
                      <div className="v2-muted-note">
                        {onboarding.account.email} · 状态：
                        {accountExpired ? "会话已过期，需重新验证" : "活跃"}
                      </div>
                    </div>
                    <div className="home-relay-btn-row">
                      {accountExpired && (
                        <button
                          type="button"
                          className="primary"
                          data-action="landing-relogin-expired"
                          onClick={() => {
                            setEmail(onboarding.account?.email ?? "");
                            setReloginRequested(true);
                          }}
                        >
                          重新登录此账号
                        </button>
                      )}
                      {!accountExpired && (
                        <button
                          type="button"
                          className="primary"
                          onClick={() => setStep(2)}
                        >
                          继续下一步 →
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {showSignInControls && (
                <div className="landing-auth-grid">
                  <div className="landing-panel-card">
                    <div className="landing-card-head">
                      <strong>账号登录（跨设备自动发现 · 可选）</strong>
                      <span className={`v2-tag ${accountService.configured ? "ok" : ""}`}>
                        {accountService.configured ? "账号服务就绪" : "未配置远端账号服务"}
                      </span>
                    </div>
                    <p className="v2-muted-note">
                      账号控制面仅记录设备目录与路由，不持有端到端加密私钥，也不读取代码或对话；令牌仅保存在系统安全存储。
                    </p>

                    {!accountService.configured && (
                      <div className="landing-unconfigured-note" data-account-unconfigured="true">
                        <span>
                          当前环境未配置默认账号服务地址。你可以直接点击右侧跳过账号或纯离线进入，或展开填写自建账号服务 URL。
                        </span>
                        <button
                          type="button"
                          className="ghost v2-xs-btn"
                          data-action="landing-toggle-custom-service"
                          onClick={handleToggleCustomService}
                        >
                          {customServiceOpen ? "收起并清除自建账号服务" : "配置自建账号服务"}
                        </button>
                      </div>
                    )}

                    {customServiceOpen && (
                      <div className="landing-advanced-box">
                        <label>
                          <span>自建账号服务 URL</span>
                          <input
                            type="url"
                            data-input="landing-custom-service-url"
                            value={customServiceUrl}
                            onChange={(e) => {
                              clearStep1Sensitive(false);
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
                              clearStep1Sensitive(false);
                              setCustomServiceLoopback(e.target.checked);
                            }}
                          />
                          <span>允许本地回环 http://127.0.0.1 调试</span>
                        </label>
                      </div>
                    )}

                    {canSignIn && (
                      <div className="landing-auth-form">
                        {effectiveServiceTarget && (
                          <div className="v2-muted-note" data-landing-auth-target={effectiveServiceTarget}>
                            当前登录目标服务：<code>{effectiveServiceTarget}</code>
                          </div>
                        )}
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
                              clearStep1Sensitive(false);
                              setAuthMethod("email");
                            }}
                          >
                            邮箱验证码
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
                              clearStep1Sensitive(false);
                              setAuthMethod("oauth");
                            }}
                          >
                            浏览器 OAuth
                          </button>
                        </div>

                        {authMethod === "email" ? (
                          <div className="landing-inline-form">
                            <input
                              type="email"
                              data-input="landing-email"
                              value={email}
                              onChange={(e) => setEmail(e.target.value)}
                              placeholder="name@example.com"
                              aria-label="登录邮箱"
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
                              data-action="landing-signin-start"
                              disabled={busy}
                              onClick={() => void handleSignInStart()}
                            >
                              打开浏览器登录
                            </button>
                          </div>
                        )}

                        {signInAttempt && (
                          <div className="landing-verify-box" data-landing-attempt={signInAttempt.attempt_id}>
                            {signInAttempt.method === "email" ? (
                              <>
                                <input
                                  type="text"
                                  data-input="landing-email-code"
                                  value={emailCode}
                                  onChange={(e) => setEmailCode(e.target.value)}
                                  placeholder="输入收到的验证码"
                                  aria-label="邮箱验证码"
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
                              </>
                            ) : (
                              <>
                                <input
                                  type="text"
                                  data-input="landing-callback-url"
                                  value={callbackUrl}
                                  onChange={(e) => setCallbackUrl(e.target.value)}
                                  placeholder="wovra://auth/callback?code=...&state=..."
                                  aria-label="OAuth 回调地址"
                                  {...ime.handlers}
                                />
                                <button
                                  type="button"
                                  className="primary"
                                  data-action="landing-signin-complete"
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
                      <strong>跳过账号或纯本地离线</strong>
                      <span className="v2-tag ok">立即可用</span>
                    </div>
                    <p className="v2-muted-note">
                      无需注册账号即可使用本地编码、Diff、PTY 与局域网配对。选择「立即纯离线进入」会同时断开已有盲中继与远端 Home 连接。
                    </p>
                    <div className="landing-offline-actions">
                      <button
                        type="button"
                        className="primary"
                        data-action="landing-skip-local"
                        disabled={busy}
                        onClick={() => void handleSkipLocal(true)}
                      >
                        跳过账号，继续配置 Home
                      </button>
                      <button
                        type="button"
                        className="ghost"
                        data-action="landing-go-offline"
                        disabled={busy}
                        onClick={() => void handleSkipLocal(false)}
                      >
                        立即纯离线进入（断开外部连接）
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* STEP 2: Home & Zero-Trust Blind Relay */}
          {step === 2 && (
            <section className="landing-section" data-step-content="2">
              <div className="landing-hero compact">
                <h1>选择 Home 与零信任盲中继模式</h1>
                <p>
                  决定哪台设备作为任务状态权威端与跨网通道。信任边界透明可见，后续可随时在「设置 → 设备与配对」调整。
                </p>
              </div>

              <div className="landing-mode-grid" role="radiogroup" aria-label="Home 模式">
                {homeChoices.map((choice) => {
                  const active = selectedMode === choice.home_mode;
                  const disabled = !choice.available;
                  const title =
                    choice.home_mode === "local_embedded_home"
                      ? "本机 Home + 零信任盲中继"
                      : choice.home_mode === "remote_self_hosted_home"
                        ? "连接我的另一台远程 Home"
                        : "官方云端托管 Home";
                  const desc =
                    choice.home_mode === "local_embedded_home"
                      ? "Home 状态与代码留在当前本机；已配对设备端到端加密同步，模型请求按所选引擎直连出站。"
                      : choice.home_mode === "remote_self_hosted_home"
                        ? "由常开 PC 或独享 VPS 作为 Home，局域网优先直连、跨网自动回退盲中继（需独立状态目录重启）。"
                        : "免常开设备的云端托管协调端（预留协议接口，当前版本尚未配置官方端点）。";
                  const cloudCanRead = choice.trust_boundary?.operator_can_read_content ?? true;
                  return (
                    <button
                      key={choice.home_mode}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      disabled={disabled}
                      data-home-mode-card={choice.home_mode}
                      className={`landing-mode-card ${active ? "active" : ""} ${disabled ? "disabled" : ""}`}
                      onClick={() => {
                        if (!disabled) {
                          step2DirtyRef.current = true;
                          setSelectedMode(choice.home_mode);
                        }
                      }}
                    >
                      <div className="landing-mode-head">
                        <strong>{title}</strong>
                        {choice.recommended && <span className="v2-tag ok">推荐</span>}
                        {choice.needs_relaunch && !disabled && (
                          <span className="v2-tag">需重启角色</span>
                        )}
                        {disabled && (
                          <span className="v2-tag">
                            {choice.home_mode === "cloud_managed_home" ? "未配置 · 预留" : "当前角色不可用"}
                          </span>
                        )}
                      </div>
                      <p className="landing-mode-desc">{desc}</p>
                      <div className="landing-trust-list">
                        {choice.home_mode === "cloud_managed_home" ? (
                          <>
                            <span className={`landing-trust-item ${cloudCanRead ? "warn" : "ok"}`}>
                              运营方可读内容：{cloudCanRead ? "是（透明披露）" : "否"}
                            </span>
                            <span className="landing-trust-item">
                              设备私钥留在本机：
                              {choice.trust_boundary?.operator_holds_device_keys ? "否" : "是"}
                            </span>
                          </>
                        ) : (
                          <>
                            <span className="landing-trust-item ok">
                              中继可读对话与代码：否（零知识盲转发）
                            </span>
                            <span className="landing-trust-item">
                              任务权威裁决：
                              {choice.home_mode === "local_embedded_home"
                                ? "当前本机"
                                : "你的另一台自有设备"}
                            </span>
                          </>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>

              {selectedMode === "local_embedded_home" && selectedChoice?.available && (
                <div className="landing-config-card" data-home-config="local_embedded_home">
                  <div className="landing-card-head">
                    <strong>本机 Home 与零信任盲中继设置</strong>
                    <span className="v2-tag ok">端到端加密 · 中继零密钥</span>
                  </div>

                  {homeStatus?.relay && (
                    <div className="v2-muted-note" data-landing-existing-relay="true">
                      当前已存中继：<code>{homeStatus.relay.url}</code>（
                      {homeStatus.relay.enabled ? "已启用" : "已停用"}）· 此次保存策略：
                      <strong>
                        {relayIntent === "unchanged"
                          ? "保持现状不变"
                          : relayIntent === "disable"
                            ? "停用盲中继（不断开前先落盘）"
                            : relayIntent === "remove"
                              ? "彻底移除旧中继"
                              : "启用并应用下方地址"}
                      </strong>
                    </div>
                  )}

                  <div className="landing-form-row">
                    <label>
                      <span>盲中继地址（可选，留空仅本机/局域网使用）</span>
                      <input
                        type="url"
                        data-input="landing-relay-url"
                        value={relayUrl}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          const val = e.target.value;
                          setRelayUrl(val);
                          if (!val.trim()) {
                            setRelayIntent(homeStatus?.relay ? "remove" : "unchanged");
                          } else {
                            setRelayIntent("enable");
                          }
                        }}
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
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setLanAccess(e.target.checked);
                        }}
                      />
                      <span>允许局域网设备直连（LAN 优先）</span>
                    </label>
                    <label className="landing-check">
                      <input
                        type="checkbox"
                        data-input="landing-relay-autostart"
                        checked={relayAutostart}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRelayAutostart(e.target.checked);
                          if (relayUrl.trim()) setRelayIntent("enable");
                        }}
                      />
                      <span>配置中继后随守护进程自动启动</span>
                    </label>
                    {homeStatus?.relay && (
                      <>
                        {homeStatus.relay.enabled && (
                          <button
                            type="button"
                            className={`ghost v2-xs-btn ${relayIntent === "disable" ? "active" : ""}`}
                            data-action="landing-relay-intent-disable"
                            onClick={() => {
                              step2DirtyRef.current = true;
                              setRelayIntent("disable");
                            }}
                          >
                            停用现有中继
                          </button>
                        )}
                        <button
                          type="button"
                          className={`ghost v2-xs-btn ${relayIntent === "remove" ? "active" : ""}`}
                          data-action="landing-relay-intent-remove"
                          onClick={() => {
                            step2DirtyRef.current = true;
                            setRelayUrl("");
                            setRelayCaPem("");
                            setRelayLoopback(false);
                            setRelayIntent("remove");
                          }}
                        >
                          移除旧中继
                        </button>
                      </>
                    )}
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
                      <label>
                        <span>自建中继 CA 公钥（X.509 PEM，可选）</span>
                        <textarea
                          rows={3}
                          value={relayCaPem}
                          onChange={(e) => {
                            step2DirtyRef.current = true;
                            setRelayCaPem(e.target.value);
                            if (relayUrl.trim()) setRelayIntent("enable");
                          }}
                          placeholder="-----BEGIN CERTIFICATE-----"
                          {...ime.handlers}
                        />
                      </label>
                      <label className="landing-check">
                        <input
                          type="checkbox"
                          data-input="landing-relay-loopback"
                          checked={relayLoopback}
                          onChange={(e) => {
                            step2DirtyRef.current = true;
                            setRelayLoopback(e.target.checked);
                            if (relayUrl.trim()) setRelayIntent("enable");
                          }}
                        />
                        <span>允许本地回环 ws://127.0.0.1 调试（仅开发环境）</span>
                      </label>
                    </div>
                  )}
                </div>
              )}

              {selectedMode === "remote_self_hosted_home" && selectedChoice?.available && (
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
                  {homeStatus?.daemon_role_mode !== "paired-remote" && (
                    <div className="v2-muted-note">
                      提示：当前进程为 <code>{homeStatus?.daemon_role_mode ?? "embedded-home"}</code>{" "}
                      角色。保存远端目标后，需以 <code>paired-remote</code> 角色配合独立状态目录及已完成配对的身份重启方可激活连接。
                    </div>
                  )}
                  <div className="landing-form-row">
                    <label>
                      <span>粘贴配对载荷 JSON（自动严格校验并完整替换下方目标）</span>
                      <div className="landing-inline-form">
                        <input
                          type="text"
                          data-input="landing-remote-offer"
                          value={pairingOfferPaste}
                          onChange={(e) => setPairingOfferPaste(e.target.value)}
                          placeholder='{"v":1,"kind":"wovra.pairing_offer","home":{...},"qr":{"v":2,...}}'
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
                      <span>
                        远端 Home 设备 ID *
                        {remoteNeedsDeviceId ? "（裸 QR 未含设备 ID，请手动指定）" : ""}
                      </span>
                      <input
                        type="text"
                        data-input="landing-remote-device-id"
                        value={remoteDeviceId}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRemoteDeviceId(e.target.value);
                          if (e.target.value.trim()) setRemoteNeedsDeviceId(false);
                        }}
                        placeholder="home-mac-studio"
                        {...ime.handlers}
                      />
                    </label>
                    <label>
                      <span>显示名称（可选）</span>
                      <input
                        type="text"
                        value={remoteDisplayName}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRemoteDisplayName(e.target.value);
                        }}
                        placeholder="Studio Mac"
                        {...ime.handlers}
                      />
                    </label>
                    <label>
                      <span>局域网同步地址 host:port（可选）</span>
                      <input
                        type="text"
                        data-input="landing-remote-lan"
                        value={remoteLanAddr}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRemoteLanAddr(e.target.value);
                        }}
                        placeholder="192.168.1.20:7001"
                        {...ime.handlers}
                      />
                    </label>
                    <label>
                      <span>盲中继地址 wss://（可选）</span>
                      <input
                        type="url"
                        data-input="landing-remote-relay"
                        value={remoteRelayUrl}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRemoteRelayUrl(e.target.value);
                        }}
                        placeholder="wss://relay.example.com"
                        {...ime.handlers}
                      />
                    </label>
                  </div>
                  <div className="landing-form-row">
                    <label>
                      <span>远端 Home 64 位 SHA-256 证书指纹 *</span>
                      <input
                        type="text"
                        data-input="landing-remote-cert-fp"
                        value={remoteCertFp}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRemoteCertFp(e.target.value);
                        }}
                        placeholder="64 位十六进制 SHA-256 指纹"
                        {...ime.handlers}
                      />
                    </label>
                  </div>
                  <div className="landing-form-row">
                    <label>
                      <span>自建中继 CA 公钥（X.509 PEM，同目标留空保留已存 CA）</span>
                      <textarea
                        rows={2}
                        data-input="landing-remote-ca-pem"
                        value={remoteRelayCaPem}
                        onChange={(e) => {
                          step2DirtyRef.current = true;
                          setRemoteRelayCaPem(e.target.value);
                        }}
                        placeholder="-----BEGIN CERTIFICATE-----"
                        {...ime.handlers}
                      />
                    </label>
                  </div>
                  {remoteSecurityCode && (
                    <div className="landing-security-code" data-remote-security-code={remoteSecurityCode}>
                      <span>5 组证书核验码（20 位十六进制，与 6 位配对确认码区分）：</span>
                      <code>{remoteSecurityCode}</code>
                    </div>
                  )}
                  <label className="landing-check">
                    <input
                      type="checkbox"
                      data-input="landing-remote-loopback"
                      checked={remoteLoopback}
                      onChange={(e) => {
                        step2DirtyRef.current = true;
                        setRemoteLoopback(e.target.checked);
                      }}
                    />
                    <span>允许本地回环 ws:// 调试</span>
                  </label>
                </div>
              )}

              {selectedMode === "cloud_managed_home" && selectedChoice?.available && (
                <div className="landing-config-card" data-home-config="cloud_managed_home">
                  <div className="landing-card-head">
                    <strong>官方云端托管 Home · 信任边界确认</strong>
                    <span className="v2-tag warn">云端托管</span>
                  </div>
                  <p className="v2-muted-note">
                    {selectedChoice.trust_boundary?.operator_can_read_content === false
                      ? "该云端托管 Home 已声明不可读取对话内容，设备私钥留在本机。"
                      : "云端托管 Home 的任务协调与状态由云端运营方托管，运营方可读取会话内容；你的设备私钥不会离开本机。"}
                  </p>
                  <label className="landing-check">
                    <input
                      type="checkbox"
                      checked={cloudConsent}
                      onChange={(e) => setCloudConsent(e.target.checked)}
                    />
                    <span>我已阅读并确认云端托管 Home 的信任边界</span>
                  </label>
                </div>
              )}
            </section>
          )}

          {/* STEP 3: Ready & Quick Start */}
          {step === 3 && (
            <section className="landing-section" data-step-content="3">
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
                        {probing ? "正在探测本机 Claude / Codex / Antigravity CLI…" : "暂未返回探测结果"}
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
                  clearStep1Sensitive(false);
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
                  (selectedChoice !== null && !selectedChoice.available) ||
                  (selectedMode === "remote_self_hosted_home" &&
                    (!remoteDeviceId.trim() || remoteCertFp.trim().length !== 64))
                }
                onClick={() => void handleApplyHomeMode()}
              >
                {busy ? "正在应用…" : "保存并继续 →"}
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

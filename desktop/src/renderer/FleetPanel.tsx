import { useCallback, useEffect, useRef, useState } from "react";
import type {
  M3AdapterInfo,
  M3Engine,
  M3FleetStatus,
  M3MultiMachineTask,
  M3RestoreVerifyResult,
  M3RunnerInfo,
  M3TaskMergeInput,
  M3TaskMergeResult,
} from "../shared/types";
import { errorText } from "./errors";
import "./panels.css";

const POLL_MS = 2_000;
const HEARTBEAT_TIMEOUT_MS = 30_000;

const LIFECYCLE_STAGES = [
  "queued",
  "leased",
  "claimed",
  "running",
  "verifying",
  "succeeded",
] as const;

const ENGINE_OPTIONS: readonly { value: M3Engine; label: string }[] = [
  { value: "codex", label: "Codex" },
  { value: "claude", label: "Claude Code" },
  { value: "acp", label: "ACP stdio" },
];

function parseTags(raw: string): string[] {
  return raw
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function runnerHealth(r: M3RunnerInfo, nowMs: number): {
  state: "online" | "stale" | "offline";
  label: string;
  chipClass: string;
  ageText: string;
} {
  const ageMs = r.last_heartbeat_ms !== null ? Math.max(0, nowMs - r.last_heartbeat_ms) : null;
  const ageText =
    ageMs === null ? "无心跳记录" : `${Math.floor(ageMs / 1000)}s 前`;
  if (!r.online) {
    return { state: "offline", label: "离线", chipClass: "host-error", ageText };
  }
  if (!r.healthy || (ageMs !== null && ageMs > HEARTBEAT_TIMEOUT_MS)) {
    return { state: "stale", label: "心跳超时 (>30s)", chipClass: "host-warn", ageText };
  }
  return { state: "online", label: "在线健康", chipClass: "host-ok", ageText };
}

function describeHomeMode(mode: M3FleetStatus["home_mode"]): {
  label: string;
  chipClass: string;
  detail: string;
} {
  switch (mode) {
    case "active":
      return {
        label: "Active（可派发）",
        chipClass: "host-ok",
        detail: "本机 Home 处于活跃主节点模式，允许派发多机任务。",
      };
    case "restored_read_only":
      return {
        label: "RestoredReadOnly（恢复只读）",
        chipClass: "host-warn",
        detail:
          "当前处于恢复只读模式，已禁止派发任何新执行任务。请确认旧 Home 已离线隔离后执行 ConfirmIsolation 再恢复派发。",
      };
    case "sealed":
      return {
        label: "Sealed（已封存）",
        chipClass: "host-error",
        detail: "当前 Home 已永久封存，禁止派发新任务与写入状态。",
      };
    case "stopped":
      return {
        label: "Stopped（未启动）",
        chipClass: "host-warn",
        detail: "本机 Home 服务未运行，请先在「设备与审批」页启动 Home 后再派发多机任务。",
      };
  }
}

function summarizeManifest(manifest: unknown): string {
  if (manifest === null || manifest === undefined) return "无产物清单";
  if (typeof manifest === "string") return manifest;
  if (Array.isArray(manifest)) return `${manifest.length} 项产物`;
  if (typeof manifest === "object") {
    const o = manifest as Record<string, unknown>;
    if (Array.isArray(o.entries)) return `${o.entries.length} 项产物`;
    if (Array.isArray(o.files)) return `${o.files.length} 个文件`;
    if (typeof o.summary === "string") return o.summary;
    const keys = Object.keys(o);
    return keys.length === 0 ? "空清单" : JSON.stringify(o).slice(0, 160);
  }
  return String(manifest);
}

function adapterDegradations(a: M3AdapterInfo): string[] {
  const notes: string[] = [];
  if (!a.available) notes.push("适配器当前不可用（本机未检测到可执行程序）");
  if (!a.capabilities.resume) notes.push("不支持 resume：中断后需重新派发任务");
  if (!a.capabilities.cancel) notes.push("不支持 cancel：取消请求仅能等待当前回合结束");
  if (!a.capabilities.steer) notes.push("不支持 steer：运行中追问将排队或降级处理");
  if (!a.capabilities.streaming) notes.push("不支持 streaming：仅在完成后返回聚合结果");
  return notes;
}

type Step = "done" | "active" | undefined;

/** A failed or reconciling task does not say how far it got, so no stage is claimed for it. */
function stepState(state: string, stage: (typeof LIFECYCLE_STAGES)[number]): Step {
  const current = (LIFECYCLE_STAGES as readonly string[]).indexOf(state);
  const index = LIFECYCLE_STAGES.indexOf(stage);
  if (current < 0 || index > current) return undefined;
  return index < current || state === "succeeded" ? "done" : "active";
}

const TASK_TONE: Record<string, string> = {
  succeeded: "ok",
  failed: "err",
  reconciling: "warn",
  cancel_requested: "warn",
  queued: "idle",
};

const CAPABILITIES = ["resume", "cancel", "steer", "streaming"] as const;

function SectionHead({ title, count }: { title: string; count?: number }) {
  return (
    <div className="wv-sec">
      <h3>{title}</h3>
      {count !== undefined && <span className="wv-count">{count}</span>}
    </div>
  );
}

const SHA_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

function pickHex(v: unknown, re: RegExp, stripSha256Prefix = false): string | null {
  if (typeof v !== "string") return null;
  let s = v.trim();
  if (stripSha256Prefix && s.startsWith("sha256:")) s = s.slice(7);
  return re.test(s) ? s : null;
}

interface VerifiedMergeInfo {
  binding: M3TaskMergeInput | null;
  evidence: string[];
}

function extractVerifiedMergeInfo(task: M3MultiMachineTask): VerifiedMergeInfo | null {
  const status = (task.verification_status ?? "").trim().toLowerCase();
  if (status !== "passed" && status !== "verified") return null;

  const evidence: string[] = [
    `验证机: ${task.verifier_runner ?? "独立验证机"}`,
    `验证状态: ${task.verification_status}`,
  ];
  const raw = task.artifact_manifest;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { binding: null, evidence };
  }
  const o = raw as Record<string, unknown>;
  const candidate_sha = pickHex(
    o.candidate_sha ?? o.result_commit_or_patch ?? o.result_commit,
    SHA_RE
  );
  const expected_target_sha = pickHex(o.expected_target_sha ?? o.baseline_commit, SHA_RE);
  const bundle_sha256 = pickHex(o.bundle_sha256 ?? o.bundle_or_patch_object, SHA256_RE, true);

  if (typeof o.toolchain === "string" && o.toolchain) evidence.push(`工具链: ${o.toolchain}`);
  if (typeof o.test_cmd === "string" && o.test_cmd) {
    const code = typeof o.test_exit_code === "number" ? ` (exit=${o.test_exit_code})` : "";
    evidence.push(`测试命令: ${o.test_cmd}${code}`);
  }
  if (typeof o.summary === "string" && o.summary) evidence.push(`摘要: ${o.summary}`);
  if (Array.isArray(o.files) && o.files.length > 0) {
    evidence.push(`变更文件 (${o.files.length}): ${o.files.slice(0, 4).join(", ")}`);
  }

  const binding =
    candidate_sha && expected_target_sha && bundle_sha256
      ? {
          task_id: task.task_id,
          candidate_sha,
          expected_target_sha,
          bundle_sha256,
        }
      : null;

  return { binding, evidence };
}

export function FleetPanel({
  fleet: externalFleet,
  fleetError: externalError,
  onRefreshFleet,
  onStatus,
}: {
  fleet?: M3FleetStatus | null;
  fleetError?: string | null;
  onRefreshFleet?: () => Promise<M3FleetStatus | null>;
  onStatus: (text: string) => void;
}) {
  const [localFleet, setLocalFleet] = useState<M3FleetStatus | null>(null);
  const [adapters, setAdapters] = useState<M3AdapterInfo[]>([]);
  const [localError, setLocalError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const fleet = onRefreshFleet ? (externalFleet ?? null) : localFleet;
  const loadError = onRefreshFleet ? (externalError ?? null) : localError;

  // ConfirmIsolation form: starts strictly empty so user must verify & match server origin
  // and supply an auditable isolation proof (`sealed_receipt` or `external_attestation`).
  const [oldHomeId, setOldHomeId] = useState("");
  const [oldHomeEpoch, setOldHomeEpoch] = useState("");
  const [isolationProofKind, setIsolationProofKind] = useState<
    "external_attestation" | "sealed_receipt"
  >("external_attestation");
  const [isolationProof, setIsolationProof] = useState("");
  const [confirmIsoChecked, setConfirmIsoChecked] = useState(false);

  // Multi-machine task dispatch form
  const [taskSession, setTaskSession] = useState("main");
  const [taskPrompt, setTaskPrompt] = useState("");
  const [taskEngine, setTaskEngine] = useState<M3Engine>("codex");
  const [taskNeeds, setTaskNeeds] = useState("");
  const [pinnedRunner, setPinnedRunner] = useState("");
  const [verifierRunner, setVerifierRunner] = useState("");
  const [budgetUnits, setBudgetUnits] = useState("10");
  const [retrySafe, setRetrySafe] = useState(true);
  const [lastSubmitMsg, setLastSubmitMsg] = useState<string | null>(null);

  // Per-task CAS merge outcomes / errors
  const [mergeResults, setMergeResults] = useState<Record<string, M3TaskMergeResult>>({});
  const [mergeErrors, setMergeErrors] = useState<Record<string, string>>({});

  // Encrypted backup & restore verification (passphrases cleared immediately on submit!)
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [restorePath, setRestorePath] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [restoreResult, setRestoreResult] = useState<M3RestoreVerifyResult | null>(null);

  // 6 failure drills
  const [drillIterations, setDrillIterations] = useState("20");

  const inFlight = useRef<Promise<void> | null>(null);
  const fetchAll = useCallback((): Promise<void> => {
    inFlight.current ??= Promise.all([
      onRefreshFleet ? onRefreshFleet() : window.wovra.m3FleetStatus(),
      window.wovra.m3ListAdapters().catch(() => ({ adapters: [] as M3AdapterInfo[] })),
    ])
      .then(([st, ad]) => {
        if (!onRefreshFleet) {
          setLocalFleet(st);
          setLocalError(null);
        }
        setAdapters(ad.adapters);
        setNowMs(Date.now());
      })
      .catch((err: unknown) => {
        if (!onRefreshFleet) setLocalError(errorText(err));
      })
      .finally(() => {
        inFlight.current = null;
      });
    return inFlight.current;
  }, [onRefreshFleet]);

  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      await fetchAll();
      if (!stopped) timer = window.setTimeout(tick, POLL_MS);
    };
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [fetchAll]);

  const runAction = async (label: string, fn: () => Promise<string>) => {
    if (busy) return;
    setBusy(true);
    try {
      const msg = await fn();
      await fetchAll();
      onStatus(msg);
    } catch (err) {
      await fetchAll();
      onStatus(`${label}失败: ${errorText(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const submitTask = () =>
    runAction("多机派发任务", async () => {
      const units = Number(budgetUnits.trim());
      if (!Number.isInteger(units) || units < 1 || units > 1_000_000) {
        throw new Error("budget_units 必须是 1–1000000 的正整数");
      }
      const res = await window.wovra.m3SubmitTask({
        session: taskSession.trim() || "main",
        prompt: taskPrompt.trim(),
        needs: parseTags(taskNeeds),
        engine: taskEngine,
        budget_units: units,
        retry_safe: retrySafe,
        ...(pinnedRunner.trim() ? { pinned_runner: pinnedRunner.trim() } : {}),
        ...(verifierRunner.trim() ? { verifier_runner: verifierRunner.trim() } : {}),
      });
      setTaskPrompt("");
      const summary = `任务 ${res.task_id} (${res.state}) · 路由理由: ${res.routing_reason || "默认"} · 分配执行机: ${res.assigned_runner ?? "等待调度"}`;
      setLastSubmitMsg(summary);
      return summary;
    });

  const mergeTask = (binding: M3TaskMergeInput) =>
    runAction("安全 CAS 发布多机产物", async () => {
      setMergeErrors((prev) => {
        const next = { ...prev };
        delete next[binding.task_id];
        return next;
      });
      try {
        const res = await window.wovra.m3MergeTask(binding);
        setMergeResults((prev) => ({ ...prev, [binding.task_id]: res }));
        return res.merged
          ? `任务 ${binding.task_id} 已安全 CAS 发布至 ${res.published_ref} (${res.candidate_sha.slice(0, 12)})`
          : `任务 ${binding.task_id} 未合并：${res.status}`;
      } catch (err) {
        setMergeErrors((prev) => ({ ...prev, [binding.task_id]: errorText(err) }));
        throw err;
      }
    });

  const confirmIsolation = () =>
    runAction("确认旧主已隔离", async () => {
      if (!confirmIsoChecked) throw new Error("请先勾选旧主已隔离二次确认");
      const originId = fleet?.old_home_id ?? null;
      const originEpoch = fleet?.old_home_epoch ?? null;
      if (!originId || originEpoch === null || !Number.isSafeInteger(originEpoch) || originEpoch < 1) {
        throw new Error("服务端未提供有效的恢复来源 old_home_id / old_home_epoch");
      }
      const enteredId = oldHomeId.trim();
      const epoch = Number(oldHomeEpoch.trim());
      if (enteredId !== originId || !Number.isSafeInteger(epoch) || epoch !== originEpoch) {
        throw new Error(
          `输入与服务端恢复来源不匹配（期望 ${originId} / epoch ${originEpoch}）`
        );
      }
      const proofText = isolationProof.trim();
      if (!proofText) {
        throw new Error("请提供旧主封存回执（sealed_receipt）或可审计的外部隔离证明");
      }
      const proof =
        isolationProofKind === "sealed_receipt"
          ? { sealed_receipt: proofText }
          : { external_attestation: proofText };
      const res = await window.wovra.m3ConfirmIsolation(enteredId, epoch, proof);
      setOldHomeId("");
      setOldHomeEpoch("");
      setIsolationProof("");
      setConfirmIsoChecked(false);
      return `ConfirmIsolation ${res.confirmed ? "成功" : "未确认"}（home_mode → ${res.home_mode}）`;
    });

  const createBackup = () => {
    const secret = backupPassphrase;
    setBackupPassphrase(""); // Clear secret from React state immediately before IPC!
    return runAction("创建加密备份", async () => {
      if (!fleet || !fleet.backup_supported || fleet.home_scope === "remote") {
        throw new Error("当前连接远端 Home，请通过远端 VPS 定时任务或 wovra CLI 执行备份");
      }
      if (secret.length < 8) throw new Error("备份口令长度至少 8 位");
      const b = await window.wovra.m3CreateBackup(secret);
      setRestorePath((prev) => prev || b.path);
      return `已创建加密备份 ${b.backup_id}（${b.object_count} 个对象，${formatBytes(b.total_bytes)}）`;
    });
  };

  const verifyRestore = () => {
    const secret = restorePassphrase;
    const targetPath = restorePath.trim();
    setRestorePassphrase(""); // Clear secret from React state immediately before IPC!
    return runAction("校验加密备份恢复", async () => {
      if (!targetPath) throw new Error("请填写备份文件路径");
      if (secret.length < 8) throw new Error("恢复口令长度至少 8 位");
      const res = await window.wovra.m3VerifyRestore(targetPath, secret);
      setRestoreResult(res);
      return res.ok
        ? `备份校验通过：已校验 ${res.verified_objects} 个对象，缺失 0，篡改 0（模式: ${res.home_mode}）`
        : `备份校验发现异常：缺失 ${res.missing_objects}，篡改 ${res.tampered_objects}`;
    });
  };

  const runDrills = () =>
    runAction("运行 6 项故障演练", async () => {
      const n = Number(drillIterations.trim());
      if (!Number.isInteger(n) || n < 1 || n > 500) {
        throw new Error("每项演练次数必须在 1–500 之间");
      }
      const res = await window.wovra.m3RunDrills(n);
      return `故障演练完成：总计 ${res.total_iterations} 轮，结果 ${res.ok ? "全部通过" : "存在失败"}`;
    });

  const mode = fleet?.home_mode ?? "active";
  const modeInfo = describeHomeMode(mode);
  // P0-2: Only non-active home modes block dispatch; `execute_enabled === false` is a pure Home
  // coordinator (e.g. always-on VPS) that routes tasks to remote Runners and MUST allow dispatch.
  const canDispatch = fleet?.home_mode === "active";
  const isCoordinatorOnly = fleet?.home_mode === "active" && !fleet.execute_enabled;

  // P0-8: ConfirmIsolation requires exact match against server-persisted restore origin.
  const originId = fleet?.old_home_id ?? null;
  const originEpoch = fleet?.old_home_epoch ?? null;
  const originValid = Boolean(
    originId &&
      originId.trim().length > 0 &&
      originEpoch !== null &&
      Number.isSafeInteger(originEpoch) &&
      originEpoch >= 1
  );
  const enteredId = oldHomeId.trim();
  const enteredEpoch = oldHomeEpoch.trim();
  const isolationMatches =
    originValid && enteredId === originId && enteredEpoch === String(originEpoch);
  const isolationHasInput = enteredId.length > 0 || enteredEpoch.length > 0;
  const proofValid = isolationProof.trim().length > 0;

  // P1-8: Never run local desktop backup against a remote Home (would back up an empty local DB).
  const remoteBackupBlocked =
    fleet !== null && (!fleet.backup_supported || fleet.home_scope === "remote");
  const backupAllowed = fleet !== null && !remoteBackupBlocked;

  const pinnedInfo = pinnedRunner.trim()
    ? fleet?.runners.find((r) => r.device_id === pinnedRunner.trim()) ?? null
    : null;
  const pinnedOffline = pinnedInfo !== null && (!pinnedInfo.online || !pinnedInfo.healthy);

  return (
    <div className="wv wv-scroll" data-panel="fleet">
      <SectionHead title="Home 模式与安全闸门" />
      {loadError && (
        <div className="host-alert host-warn" data-m3="status-error" role="alert">
          <strong>M3 多机状态不可用</strong>
          <span>{loadError}</span>
        </div>
      )}

      {fleet && fleet.home_mode !== "active" && (
        <div
          className={`host-alert ${fleet.home_mode === "sealed" ? "host-error" : "host-warn"}`}
          data-host="m3-home-mode-alert"
          data-m3-home-mode={fleet.home_mode}
          role="alert"
        >
          <strong>{modeInfo.label} — 禁止派发新任务</strong>
          <span>{modeInfo.detail}</span>

          {fleet.home_mode === "restored_read_only" && (
            <div className="host-form" data-m3="confirm-isolation-box">
              <div className="host-origin" data-m3="restore-origin">
                {originValid ? (
                  <>
                    <span>恢复来源（服务端持久化）：</span>
                    <strong className="host-mono" data-m3="origin-home-id">
                      {originId}
                    </strong>
                    <span> · epoch </span>
                    <strong className="host-mono" data-m3="origin-home-epoch">
                      {originEpoch}
                    </strong>
                  </>
                ) : (
                  <span data-m3="origin-missing">
                    服务端未返回有效的恢复来源 old_home_id / old_home_epoch，禁止盲目激活。
                  </span>
                )}
              </div>
              <div className="host-form-row">
                <input
                  className="host-input"
                  data-m3-input="old-home-id"
                  aria-label="确认旧 Home ID"
                  value={oldHomeId}
                  onChange={(e) => setOldHomeId(e.target.value)}
                  placeholder={originId ? `精确输入 ${originId}` : "旧 Home ID（old_home_id）"}
                />
                <input
                  className="host-input"
                  data-m3-input="old-home-epoch"
                  aria-label="确认旧 Home Epoch"
                  value={oldHomeEpoch}
                  onChange={(e) => setOldHomeEpoch(e.target.value)}
                  placeholder={
                    originEpoch !== null ? `精确输入 ${originEpoch}` : "old_home_epoch"
                  }
                />
              </div>
              {originValid && isolationHasInput && !isolationMatches && (
                <div data-m3="isolation-mismatch">
                  输入与服务端恢复来源不匹配，请精确输入 {originId} 与 epoch {originEpoch}
                </div>
              )}
              <select
                className="host-input"
                data-m3-input="isolation-proof-kind"
                aria-label="隔离证明类型"
                value={isolationProofKind}
                onChange={(e) =>
                  setIsolationProofKind(e.target.value as "external_attestation" | "sealed_receipt")
                }
              >
                <option value="external_attestation">外部隔离证明 (external_attestation)</option>
                <option value="sealed_receipt">旧主封存回执 JSON (sealed_receipt)</option>
              </select>
              <textarea
                className="host-input"
                data-m3-input="isolation-proof"
                aria-label="旧主隔离证明"
                rows={3}
                value={isolationProof}
                onChange={(e) => setIsolationProof(e.target.value)}
                placeholder={
                  isolationProofKind === "sealed_receipt"
                    ? "粘贴旧 Home 签发的封存回执 JSON（sealed_receipt）…"
                    : "填写可审计的旧主离线隔离证明（external_attestation，例如断网/关机核验记录）…"
                }
              />
              {originValid && isolationMatches && !proofValid && (
                <div data-m3="isolation-proof-missing">
                  需要提供非空隔离证明（sealed_receipt 或 external_attestation）才可激活
                </div>
              )}
              <label className="host-confirm">
                <input
                  type="checkbox"
                  data-m3-confirm-isolation-check
                  checked={confirmIsoChecked}
                  onChange={(e) => setConfirmIsoChecked(e.target.checked)}
                />
                <span>我已确认旧 Home 主节点已离线/断网隔离，不会与当前恢复节点同时运行</span>
              </label>
              <div className="host-actions">
                <button
                  className="host-approve"
                  data-action="m3-confirm-isolation"
                  disabled={
                    busy || !originValid || !isolationMatches || !proofValid || !confirmIsoChecked
                  }
                  onClick={() => void confirmIsolation()}
                >
                  确认旧主已隔离（ConfirmIsolation）
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="wv-card wv-stack" data-m3="home-mode-card">
        <div className="wv-gates">
          <div className="wv-gate">
            <span>Home 模式</span>
            <span className={`host-chip ${modeInfo.chipClass}`} data-m3="home-mode">
              {modeInfo.label}
            </span>
          </div>
          <div className="wv-gate">
            <span>远端任务派发</span>
            <span
              className={`host-chip ${canDispatch ? "host-ok" : "host-error"}`}
              data-m3="dispatch-enabled"
            >
              {canDispatch ? "允许派发" : "已禁止"}
            </span>
          </div>
          <div className="wv-gate">
            <span>本机执行</span>
            <span
              className={`host-chip ${
                isCoordinatorOnly
                  ? "host-pending"
                  : fleet?.home_mode === "active" && fleet.execute_enabled
                    ? "host-ok"
                    : "host-error"
              }`}
              data-m3="execute-enabled"
            >
              {isCoordinatorOnly
                ? "纯 Home 协调模式：仅派发至远端 Runner"
                : fleet?.home_mode === "active" && fleet.execute_enabled
                  ? "已启用"
                  : "已禁用"}
            </span>
          </div>
        </div>
        <div className="wv-actions">
          <button
            className="wv-btn wv-sm"
            data-action="m3-refresh"
            disabled={busy}
            onClick={() => void fetchAll()}
          >
            刷新机群状态
          </button>
        </div>
      </div>

      <SectionHead title="Runner 机群" count={fleet?.runners.length ?? 0} />
      <div data-m3="runners">
        {(fleet?.runners.length ?? 0) === 0 ? (
          <div className="wv-empty">暂无已注册的执行机 Runner</div>
        ) : (
          fleet!.runners.map((r) => {
            const h = runnerHealth(r, nowMs);
            return (
              <div
                key={r.device_id}
                className="wv-card wv-stack"
                data-m3-runner={r.device_id}
                data-m3-runner-state={h.state}
              >
                <div className="host-identity-box">
                  <div className="host-identity-head">
                    <strong data-m3="runner-id">{r.device_id}</strong>
                    <span className={`host-chip ${h.chipClass}`} data-m3="runner-state">
                      {h.label}
                    </span>
                  </div>
                </div>
                <div className="wv-tags">
                  <span className="wv-tag">
                    {r.os}/{r.arch}
                  </span>
                  <span className="wv-tag">
                    <i>隔离</i>
                    {r.isolation_level}
                  </span>
                  <span className="wv-tag" data-tone={r.free_slots > 0 ? undefined : "warn"}>
                    <i>空闲槽位</i>
                    {r.free_slots}
                  </span>
                  <span className="wv-tag" data-tone={r.on_ac_power ? undefined : "warn"}>
                    <i>供电</i>
                    {r.on_ac_power ? "交流" : "电池"}
                  </span>
                  <span className="wv-tag" data-tone={h.state === "online" ? undefined : "warn"}>
                    <i>心跳</i>
                    {h.ageText}
                  </span>
                </div>
                {(r.toolchains.length > 0 || r.models.length > 0) && (
                  <dl className="wv-kv">
                    {r.toolchains.length > 0 && (
                      <>
                        <dt>工具链</dt>
                        <dd>{r.toolchains.join(", ")}</dd>
                      </>
                    )}
                    {r.models.length > 0 && (
                      <>
                        <dt>模型</dt>
                        <dd>{r.models.join(", ")}</dd>
                      </>
                    )}
                  </dl>
                )}
                {r.labels.length > 0 && (
                  <div className="wv-tags">
                    {r.labels.map((l) => (
                      <span key={l} className="wv-tag wv-role">
                        {l}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      <SectionHead title="多引擎适配器能力" count={adapters.length} />
      <div data-m3="adapters">
        {adapters.length === 0 ? (
          <div className="wv-empty">尚未读取到适配器列表</div>
        ) : (
          adapters.map((a) => {
            const degradations = adapterDegradations(a);
            return (
              <div key={a.id} className="wv-card wv-stack" data-m3-adapter={a.id}>
                <div className="wv-card-head">
                  <div className="wv-title">
                    {a.id}
                    <span className="wv-note">{a.kind}</span>
                  </div>
                  <span className={`host-chip ${a.available ? "host-ok" : "host-error"}`}>
                    {a.available ? "可用" : "不可用"}
                  </span>
                </div>
                <div className="wv-caps">
                  {CAPABILITIES.map((cap) => (
                    <span
                      key={cap}
                      className={`host-chip ${a.capabilities[cap] ? "host-ok" : "host-warn"}`}
                      data-m3-cap={`${a.id}:${cap}`}
                    >
                      {cap}: {a.capabilities[cap] ? "✓" : "不支持"}
                    </span>
                  ))}
                </div>
                {degradations.length > 0 && (
                  <div className="wv-note" data-m3="adapter-degradation">
                    降级提示: {degradations.join("；")}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      <SectionHead title="多机任务派发" />
      <div className="wv-card wv-stack" data-m3="task-form">
        <label className="wv-field">
          <span>任务指令</span>
          <textarea
            className="wv-input"
            data-m3-input="task-prompt"
            aria-label="多机任务指令"
            rows={3}
            value={taskPrompt}
            onChange={(e) => setTaskPrompt(e.target.value)}
            placeholder="输入要派发到多机 Runner 的任务指令…"
          />
        </label>
        <div className="wv-grid wv-2">
          <label className="wv-field">
            <span>会话</span>
            <input
              className="wv-input"
              data-m3-input="task-session"
              aria-label="任务会话"
              value={taskSession}
              onChange={(e) => setTaskSession(e.target.value)}
              placeholder="main"
            />
          </label>
          <label className="wv-field">
            <span>执行引擎</span>
            <select
              className="wv-input"
              data-m3-input="task-engine"
              aria-label="执行引擎"
              value={taskEngine}
              onChange={(e) => setTaskEngine(e.target.value as M3Engine)}
            >
              {ENGINE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
          <label className="wv-field">
            <span>执行机</span>
            <select
              className="wv-input"
              data-m3-input="pinned-runner"
              aria-label="指名执行机"
              value={pinnedRunner}
              onChange={(e) => setPinnedRunner(e.target.value)}
            >
              <option value="">自动路由（不指名）</option>
              {(fleet?.runners ?? []).map((r) => (
                <option key={r.device_id} value={r.device_id}>
                  指名: {r.device_id} ({r.online ? "在线" : "离线"})
                </option>
              ))}
            </select>
          </label>
          <label className="wv-field">
            <span>独立验证机</span>
            <select
              className="wv-input"
              data-m3-input="verifier-runner"
              aria-label="独立验证机"
              value={verifierRunner}
              onChange={(e) => setVerifierRunner(e.target.value)}
            >
              <option value="">不指定</option>
              {(fleet?.runners ?? []).map((r) => (
                <option key={r.device_id} value={r.device_id}>
                  验证机: {r.device_id}
                </option>
              ))}
            </select>
          </label>
          <label className="wv-field">
            <span>
              能力标签 <i>逗号分隔</i>
            </span>
            <input
              className="wv-input"
              data-m3-input="task-needs"
              aria-label="需求能力标签"
              value={taskNeeds}
              onChange={(e) => setTaskNeeds(e.target.value)}
              placeholder="linux, rust, gpu"
            />
          </label>
          <label className="wv-field">
            <span>预算额度</span>
            <input
              className="wv-input"
              data-m3-input="budget-units"
              aria-label="预算额度"
              value={budgetUnits}
              onChange={(e) => setBudgetUnits(e.target.value)}
              placeholder="budget_units"
            />
          </label>
        </div>
        {pinnedOffline && (
          <div className="host-alert host-warn" data-m3="pinned-offline-warn" role="alert">
            <span>
              指名执行机 {pinnedRunner} 当前离线/异常：任务将保持排队等待该机恢复，绝不静默换机。
            </span>
          </div>
        )}
        {isCoordinatorOnly && (
          <div data-m3="coordinator-only-badge" role="status">
            <span className="host-chip host-pending">纯 Home 协调模式：仅派发至远端 Runner</span>
          </div>
        )}
        {/* The closed menus cut long IDs short; this is where the target is checked. */}
        <dl className="host-identity-box host-fields" data-m3="dispatch-target">
          <dt>执行机</dt>
          <dd data-m3="target-runner">{pinnedRunner || "自动路由（未指名）"}</dd>
          <dt>独立验证机</dt>
          <dd data-m3="target-verifier">{verifierRunner || "未指定"}</dd>
        </dl>
        <div className="wv-actions">
          <label className="wv-check">
            <input
              type="checkbox"
              data-m3-input="retry-safe"
              checked={retrySafe}
              onChange={(e) => setRetrySafe(e.target.checked)}
            />
            <span title="retry_safe">可安全重试</span>
          </label>
          <button
            className="wv-btn wv-primary wv-push"
            data-action="m3-submit-task"
            disabled={busy || !canDispatch || !taskPrompt.trim()}
            onClick={() => void submitTask()}
          >
            派发多机任务
          </button>
        </div>
        {lastSubmitMsg && (
          <div className="host-note" data-m3="last-submit">
            {lastSubmitMsg}
          </div>
        )}
      </div>

      <SectionHead title="多机任务流" count={fleet?.tasks.length ?? 0} />
      <div data-m3="tasks">
        {(fleet?.tasks.length ?? 0) === 0 ? (
          <div className="wv-empty">暂无多机任务</div>
        ) : (
          fleet!.tasks.map((t) => (
            <div key={t.task_id} className="wv-card wv-stack" data-m3-task={t.task_id}>
              <div className="wv-card-head">
                <div className="wv-title">
                  {t.task_id}
                  <span className="wv-note">{t.engine}</span>
                </div>
                <span
                  className="wv-pill"
                  data-tone={TASK_TONE[t.state] ?? "run"}
                  data-m3="task-state"
                >
                  {t.state} (r{t.rev})
                </span>
              </div>
              <ol className="wv-steps" aria-label="任务生命周期">
                {LIFECYCLE_STAGES.map((stage) => {
                  const step = stepState(t.state, stage);
                  return (
                    <li
                      key={stage}
                      className="wv-step"
                      data-step={step}
                      aria-current={step === "active" ? "step" : undefined}
                    >
                      {stage}
                    </li>
                  );
                })}
              </ol>
              <dl className="host-identity-box host-fields">
                <dt>执行机</dt>
                <dd data-m3="assigned-runner">{t.assigned_runner ?? "待分配"}</dd>
                {t.verifier_runner && (
                  <>
                    <dt>验证机</dt>
                    <dd data-m3="task-verifier">{t.verifier_runner}</dd>
                  </>
                )}
                <dt>路由理由</dt>
                <dd data-m3="routing-reason">{t.routing_reason || "—"}</dd>
              </dl>
              <dl className="wv-kv">
                <dt>会话</dt>
                <dd>{t.session}</dd>
                {t.verification_status && (
                  <>
                    <dt>验证状态</dt>
                    <dd>{t.verification_status}</dd>
                  </>
                )}
                <dt>产物清单</dt>
                <dd>{summarizeManifest(t.artifact_manifest)}</dd>
              </dl>
              {(() => {
                const mergeInfo = extractVerifiedMergeInfo(t);
                if (!mergeInfo) return null;
                const mergeRes = mergeResults[t.task_id];
                const mergeErr = mergeErrors[t.task_id];
                return (
                  <div
                    className="host-alert host-pending"
                    data-host="m3-merge-review"
                    data-m3-merge-task={t.task_id}
                    role="region"
                    aria-label="多机已验证产物安全 CAS 发布"
                  >
                    <strong>独立验证通过 — 审阅并安全 CAS 发布</strong>
                    <div data-m3="merge-evidence">{mergeInfo.evidence.join(" · ")}</div>
                    {mergeInfo.binding ? (
                      <>
                        <dl className="host-binding">
                          <dt>候选提交 (candidate_sha)</dt>
                          <dd data-m3-binding="candidate_sha">{mergeInfo.binding.candidate_sha}</dd>
                          <dt>期望目标基线 (expected_target_sha)</dt>
                          <dd data-m3-binding="expected_target_sha">
                            {mergeInfo.binding.expected_target_sha}
                          </dd>
                          <dt>产物包摘要 (bundle_sha256)</dt>
                          <dd data-m3-binding="bundle_sha256">{mergeInfo.binding.bundle_sha256}</dd>
                        </dl>
                        <div className="host-actions">
                          <button
                            className="host-approve"
                            data-action="m3-merge-task"
                            disabled={busy || !canDispatch || mergeRes?.merged === true}
                            onClick={() => void mergeTask(mergeInfo.binding!)}
                          >
                            {mergeRes?.merged ? "已安全 CAS 发布" : "批准并安全 CAS 发布"}
                          </button>
                        </div>
                      </>
                    ) : (
                      <span data-m3="merge-binding-missing">
                        产物清单缺少完整的 candidate_sha / expected_target_sha / bundle_sha256
                        绑定，禁止执行 CAS 发布。
                      </span>
                    )}
                    {mergeRes && (
                      <div
                        className={`host-alert ${mergeRes.merged ? "host-ok" : "host-warn"}`}
                        data-m3="merge-result"
                        role="status"
                      >
                        <strong>
                          {mergeRes.merged ? "安全 CAS 发布成功" : `未合并 (${mergeRes.status})`}
                        </strong>
                        <span className="host-mono">
                          ref={mergeRes.published_ref || "—"} · sha=
                          {mergeRes.candidate_sha || "—"} · status={mergeRes.status}
                        </span>
                      </div>
                    )}
                    {mergeErr && (
                      <div className="host-alert host-error" data-m3="merge-error" role="alert">
                        <strong>CAS 发布被拒绝</strong>
                        <span>{mergeErr}</span>
                      </div>
                    )}
                  </div>
                );
              })()}
            </div>
          ))
        )}
      </div>

      <SectionHead title="加密备份与恢复校验" />
      <div className="wv-card wv-stack" data-m3="backup">
        <div>
          <h4 className="wv-h4">创建端到端加密备份</h4>
          <div className="wv-note">口令不落盘、不进日志，提交后立即从界面清除。</div>
        </div>
        {remoteBackupBlocked && (
          <div className="host-alert host-warn" data-m3="backup-unsupported" role="alert">
            <strong>当前连接远端 Home，桌面端已禁用本地备份</strong>
            <span>
              当前连接远端 Home，请通过远端 VPS 定时任务或 <code>wovra</code> CLI 执行备份。
            </span>
          </div>
        )}
        <div className="wv-inline">
          <input
            className="wv-input"
            type="password"
            autoComplete="off"
            data-m3-input="backup-passphrase"
            aria-label="加密备份口令"
            disabled={!backupAllowed}
            value={backupPassphrase}
            onChange={(e) => setBackupPassphrase(e.target.value)}
            placeholder={remoteBackupBlocked ? "远端 Home 不可用" : "加密口令（至少 8 位）"}
          />
          <button
            className="wv-btn wv-primary"
            data-action="m3-create-backup"
            disabled={busy || !backupAllowed || backupPassphrase.length < 8}
            onClick={() => void createBackup()}
          >
            创建备份
          </button>
        </div>

        {(fleet?.backups.length ?? 0) > 0 && (
          <div className="wv-rows">
            {fleet!.backups.map((b) => (
              <div key={b.backup_id} className="wv-line" data-m3-backup={b.backup_id}>
                <div>
                  <div className="wv-mono">{b.backup_id}</div>
                  <div className="wv-note">
                    {b.object_count} 对象 · {formatBytes(b.total_bytes)} · {b.sha256.slice(0, 12)}
                  </div>
                </div>
                <button
                  className="wv-btn wv-sm"
                  onClick={() => setRestorePath(b.path)}
                  data-action="m3-use-backup-path"
                >
                  填入校验
                </button>
              </div>
            ))}
          </div>
        )}

        <hr className="wv-divider" />
        <div>
          <h4 className="wv-h4">恢复前完整性校验</h4>
          <div className="wv-note">检查对象闭包是否完整、内容是否被篡改。</div>
        </div>
        <input
          className="wv-input wv-code"
          data-m3-input="restore-path"
          aria-label="待校验备份路径"
          value={restorePath}
          onChange={(e) => setRestorePath(e.target.value)}
          placeholder="备份文件路径"
        />
        <div className="wv-inline">
          <input
            className="wv-input"
            type="password"
            autoComplete="off"
            data-m3-input="restore-passphrase"
            aria-label="恢复校验口令"
            value={restorePassphrase}
            onChange={(e) => setRestorePassphrase(e.target.value)}
            placeholder="备份口令（至少 8 位）"
          />
          <button
            className="wv-btn"
            data-action="m3-verify-restore"
            disabled={busy || !restorePath.trim() || restorePassphrase.length < 8}
            onClick={() => void verifyRestore()}
          >
            校验恢复
          </button>
        </div>

        {restoreResult && (
          <div
            className={`host-alert ${
              restoreResult.ok &&
              restoreResult.missing_objects === 0 &&
              restoreResult.tampered_objects === 0
                ? "host-ok"
                : "host-error"
            }`}
            data-m3="restore-verify-result"
            role="status"
          >
            <strong>{restoreResult.ok ? "恢复闭包校验通过" : "恢复校验失败"}</strong>
            <span>
              模式: {restoreResult.home_mode} · 已校验对象: {restoreResult.verified_objects} · 缺失:{" "}
              {restoreResult.missing_objects} · 篡改: {restoreResult.tampered_objects} · 可确认隔离:{" "}
              {restoreResult.can_confirm_isolation ? "是" : "否"}
            </span>
          </div>
        )}
      </div>

      <SectionHead title="故障演练" />
      <div className="wv-card wv-stack" data-m3="drills">
        <div className="wv-inline">
          <label className="wv-field">
            <span>
              每项轮数 <i>1–500</i>
            </span>
            <input
              className="wv-input"
              data-m3-input="drill-iterations"
              aria-label="每项演练轮数"
              value={drillIterations}
              onChange={(e) => setDrillIterations(e.target.value)}
              placeholder="20"
            />
          </label>
          <button
            className="wv-btn wv-primary"
            data-action="m3-run-drills"
            disabled={busy}
            onClick={() => void runDrills()}
          >
            运行 6 项演练
          </button>
        </div>

        {fleet?.drills_summary && (
          <div className="wv-stack" data-m3="drills-summary">
            <div
              className={`host-alert ${fleet.drills_summary.ok ? "host-ok" : "host-error"}`}
              role="status"
            >
              <strong>
                {fleet.drills_summary.ok ? "全部演练通过" : "演练存在失败"}（总计{" "}
                {fleet.drills_summary.total_iterations} 轮）
              </strong>
            </div>
            <div className="wv-rows">
              {fleet.drills_summary.drills.map((d) => (
                <div key={d.name} className="wv-line" data-m3-drill={d.name}>
                  <div>
                    <div className="wv-mono">{d.name}</div>
                    {d.sample_trace_ids.length > 0 && (
                      <div className="wv-note">
                        trace: {d.sample_trace_ids.slice(0, 2).join(", ")}
                      </div>
                    )}
                  </div>
                  <span className="wv-pill" data-tone={d.failed > 0 ? "err" : "ok"}>
                    {d.passed}/{d.iterations} 通过
                    {d.failed > 0 && ` · 失败 ${d.failed}`}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { M3BackupInfo, M3FleetStatus, M3RestoreVerifyResult } from "../shared/types";
import { errorText } from "./errors";
import { Notice, Row, Section } from "./settingsUi";
import "./settings.css";

const POLL_MS = 2_000;
const MIN_PASSPHRASE = 8;

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

const formatTime = (ms: number) =>
  new Date(ms).toLocaleString("zh-CN", { dateStyle: "medium", timeStyle: "short" });

const shellQuote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`;

/**
 * Bringing a restored copy back to work takes three commands on the device that holds it: wovrad
 * has no call that does it, on purpose, because each step leaves evidence of its own.
 */
function reactivationCommands(oldHomeId: string | null, oldHomeEpoch: number | null): string {
  const id = oldHomeId ? shellQuote(oldHomeId) : "<旧设备标识>";
  return [
    "# 把 <数据目录> 换成恢复时选择的目录",
    "wovra home status --home-dir <数据目录>",
    "# 把 <恢复标识> 换成上一条命令显示的 restore_instance_id",
    `wovra home record-isolation-proof --home-dir <数据目录> --restore-instance-id <恢复标识> --old-home-id ${id} --old-home-epoch ${oldHomeEpoch ?? "<旧设备代次>"} --external-attestation <停用旧设备的方式>`,
    "wovra home reconcile-restored-state --home-dir <数据目录> --restore-instance-id <恢复标识> --operator <你的名字>",
    "wovra home activate-restored-home --home-dir <数据目录> --restore-instance-id <恢复标识> --operator <你的名字>",
  ].join("\n");
}

const restoreCommand = (path: string) =>
  [
    "# 先把备份密码存进环境变量 WOVRA_BACKUP_PASSWORD",
    `wovra backup restore --backup ${shellQuote(path)} --target <新目录> --new-home-id <新设备名> --passphrase-env WOVRA_BACKUP_PASSWORD`,
  ].join("\n");

export function FleetPanel({
  fleet: externalFleet,
  fleetError: externalError,
  onRefreshFleet,
  onStatus,
  onChangeHome,
}: {
  fleet?: M3FleetStatus | null;
  fleetError?: string | null;
  onRefreshFleet?: () => Promise<M3FleetStatus | null>;
  onStatus: (text: string) => void;
  /** Opens the choice of where conversations are kept. */
  onChangeHome?: () => void;
}) {
  const [localFleet, setLocalFleet] = useState<M3FleetStatus | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<{ text: string; detail: string } | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const fleet = onRefreshFleet ? (externalFleet ?? null) : localFleet;
  const loadError = onRefreshFleet ? (externalError ?? null) : localError;

  // Passwords leave this state before anything is done with them.
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [restorePath, setRestorePath] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [checked, setChecked] = useState<{ path: string; result: M3RestoreVerifyResult } | null>(
    null
  );

  const inFlight = useRef<Promise<void> | null>(null);
  const fetchStatus = useCallback((): Promise<void> => {
    inFlight.current ??= (onRefreshFleet ? onRefreshFleet() : window.wovra.m3FleetStatus())
      .then((next) => {
        if (onRefreshFleet) return;
        setLocalFleet(next);
        setLocalError(null);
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
      await fetchStatus();
      if (!stopped) timer = window.setTimeout(tick, POLL_MS);
    };
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [fetchStatus]);

  const runAction = async (failed: string, fn: () => Promise<string>) => {
    if (busy) return;
    setBusy(true);
    setFailure(null);
    try {
      const msg = await fn();
      await fetchStatus();
      onStatus(msg);
    } catch (err) {
      setFailure({ text: failed, detail: errorText(err) });
      await fetchStatus();
    } finally {
      setBusy(false);
    }
  };

  const createBackup = () => {
    const secret = backupPassphrase;
    setBackupPassphrase("");
    return runAction("没有创建备份，请重试", async () => {
      if (!fleet || !fleet.backup_supported || fleet.home_scope === "remote") {
        throw new Error("备份需要在保存对话的设备上创建");
      }
      if (secret.length < MIN_PASSPHRASE) throw new Error("密码至少 8 位");
      await window.wovra.m3CreateBackup(secret);
      return "已创建备份";
    });
  };

  const checkBackup = () => {
    const secret = restorePassphrase;
    const path = restorePath.trim();
    setRestorePassphrase("");
    setChecked(null);
    return runAction("没有完成检查，请核对文件和密码", async () => {
      if (!path) throw new Error("请填写备份文件的位置");
      if (secret.length < MIN_PASSPHRASE) throw new Error("密码至少 8 位");
      const result = await window.wovra.m3VerifyRestore(path, secret);
      setChecked({ path, result });
      return result.ok ? "备份完整" : "备份已损坏";
    });
  };

  const copy = (key: string, text: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => {
        setCopied(key);
        window.setTimeout(() => setCopied((now) => (now === key ? null : now)), 1800);
      },
      () => onStatus("无法访问剪贴板")
    );
  };

  const copyButton = (key: string, label: string, text: string): ReactNode => (
    <button
      type="button"
      className="set-btn"
      data-action={`copy-${key.split(":")[0]}`}
      onClick={() => copy(key, text)}
    >
      {copied === key ? "已复制" : label}
    </button>
  );

  // Never back up here while the conversations are elsewhere: that would save an empty copy.
  const remote = fleet?.home_scope === "remote";
  const unsupported = fleet !== null && (!fleet.backup_supported || remote);
  const commands = reactivationCommands(fleet?.old_home_id ?? null, fleet?.old_home_epoch ?? null);
  const oldHome = fleet?.old_home_id;

  return (
    <div className="set set-panel" data-panel="fleet">
      {loadError && (
        <Notice data-m3="status-error" detail={loadError}>
          {remote ? "连接不上保存对话的设备，正在重试" : "暂时无法读取备份，正在重试"}
        </Notice>
      )}
      {fleet?.home_mode === "restored_read_only" && (
        <div
          className="set-notice"
          data-tone="warn"
          data-host="m3-home-mode-alert"
          data-m3-home-mode={fleet.home_mode}
          role="alert"
        >
          <div className="set-row">
            <div className="set-row-text">
              与其他设备共用的对话已从备份恢复，目前只能查看。请先停用旧设备
              {oldHome && (
                <>
                  <strong data-m3="origin-home-id"> {oldHome}</strong>
                </>
              )}
              ，再在终端运行恢复命令。两台设备同时使用会使对话互相冲突。
            </div>
            <div className="set-row-control">
              {copyButton("reactivation-commands", "复制命令", commands)}
            </div>
          </div>
          <details>
            <summary>查看命令</summary>
            <pre data-m3="reactivation-commands">{commands}</pre>
          </details>
        </div>
      )}
      {fleet?.home_mode === "sealed" && (
        <div
          className="set-notice"
          data-tone="warn"
          data-host="m3-home-mode-alert"
          data-m3-home-mode={fleet.home_mode}
          role="alert"
        >
          <div className="set-row">
            <div className="set-row-text">
              与其他设备共用的对话已由另一台设备接管，在这台电脑上只能查看。要继续使用，请改为连接那台设备。
            </div>
            {onChangeHome && (
              <div className="set-row-control">
                <button
                  type="button"
                  className="set-btn"
                  data-action="m3-change-home"
                  onClick={onChangeHome}
                >
                  更改
                </button>
              </div>
            )}
          </div>
        </div>
      )}
      {failure && (
        <Notice tone="error" data-m3="action-error" detail={failure.detail}>
          {failure.text}
        </Notice>
      )}

      {unsupported ? (
        <Section title="创建备份">
          <Row
            data-m3="backup-unsupported"
            label={
              remote
                ? "对话保存在另一台设备上，请在那台设备上备份"
                : "配对其他设备后才能备份"
            }
          />
        </Section>
      ) : (
        <Section title="创建备份">
          {/* Trusting a copy to hold what it does not is how data gets lost. */}
          <Row
            label="与其他设备共用的对话"
            note="只在这台电脑上的对话不会备份"
          />
          <div className="set-item" data-m3="backup">
            <form
              className="set-form"
              onSubmit={(e) => {
                e.preventDefault();
                void createBackup();
              }}
            >
              <label className="set-field">
                <span>备份密码，至少 8 位，忘记后无法恢复</span>
                <div className="set-inline">
                  <input
                    type="password"
                    autoComplete="new-password"
                    data-m3-input="backup-passphrase"
                    disabled={fleet === null}
                    value={backupPassphrase}
                    onChange={(e) => setBackupPassphrase(e.target.value)}
                  />
                  <button
                    type="submit"
                    className="set-btn"
                    data-kind="primary"
                    data-action="m3-create-backup"
                    disabled={busy || fleet === null || backupPassphrase.length < MIN_PASSPHRASE}
                  >
                    创建备份
                  </button>
                </div>
              </label>
            </form>
          </div>
        </Section>
      )}

      {(fleet?.backups.length ?? 0) > 0 && (
        <Section title="已有备份">
          {fleet!.backups.map((b: M3BackupInfo) => (
            <Row
              key={b.backup_id}
              label={formatTime(b.created_at_ms)}
              note={formatBytes(b.total_bytes)}
              data-m3-backup={b.backup_id}
            >
              {copyButton(`backup-path:${b.backup_id}`, "复制文件位置", b.path)}
              <button
                type="button"
                className="set-btn"
                data-action="m3-use-backup-path"
                onClick={() => {
                  setRestorePath(b.path);
                  setChecked(null);
                }}
              >
                选择
              </button>
            </Row>
          ))}
        </Section>
      )}

      <Section title="从备份恢复">
        <div className="set-item">
          <form
            className="set-form"
            onSubmit={(e) => {
              e.preventDefault();
              void checkBackup();
            }}
          >
            <label className="set-field">
              <span>备份文件位置</span>
              <input
                data-m3-input="restore-path"
                value={restorePath}
                onChange={(e) => {
                  setRestorePath(e.target.value);
                  setChecked(null);
                }}
              />
            </label>
            <label className="set-field">
              <span>备份密码</span>
              <div className="set-inline">
                <input
                  type="password"
                  autoComplete="off"
                  data-m3-input="restore-passphrase"
                  value={restorePassphrase}
                  onChange={(e) => setRestorePassphrase(e.target.value)}
                />
                <button
                  type="submit"
                  className="set-btn"
                  data-action="m3-verify-restore"
                  disabled={
                    busy || !restorePath.trim() || restorePassphrase.length < MIN_PASSPHRASE
                  }
                >
                  检查备份
                </button>
              </div>
            </label>
            {checked && (
              <div data-m3="restore-verify-result" data-ok={checked.result.ok} role="status">
                {checked.result.ok ? (
                  <>
                    <div className="set-row">
                      <div className="set-row-text">备份完整。请在新设备的终端运行恢复命令。</div>
                      <div className="set-row-control">
                        {copyButton("restore-command", "复制命令", restoreCommand(checked.path))}
                      </div>
                    </div>
                    <details>
                      <summary>查看命令</summary>
                      <pre>{restoreCommand(checked.path)}</pre>
                    </details>
                  </>
                ) : (
                  <span className="set-note" data-tone="warn">
                    备份已损坏，不能用来恢复：缺少 {checked.result.missing_objects} 项，被改动{" "}
                    {checked.result.tampered_objects} 项
                  </span>
                )}
              </div>
            )}
          </form>
        </div>
      </Section>
    </div>
  );
}

import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { errorText } from "./errors";
import { useIme } from "./ime";
import { encodeBase64, plainText, type PtyStore } from "./ptyStore";
import "./panels.css";

const MAX_LINES = 200;
const WELCOME = "Wovra 工作区终端：只执行固定的只读 / 工作区安全命令，不经过 shell。";
const NO_PROJECT = "";

export interface TerminalState {
  lines: string[];
  running: boolean;
  run(command: string): Promise<boolean>;
  clear(): void;
}

/**
 * Read-only commands of the project on screen. Each project has its own output, kept above
 * the layout tree so hiding the terminal does not lose it.
 */
export function useTerminal(projectId: string | null, onDenied: () => void): TerminalState {
  const [running, setRunning] = useState(false);
  const [byProject, setByProject] = useState<Record<string, string[]>>({});
  const shown = projectId ?? NO_PROJECT;

  return {
    lines: byProject[shown] ?? [WELCOME],
    running,
    clear: () => setByProject((prev) => ({ ...prev, [shown]: [] })),
    run: async (command) => {
      const cmd = command.trim();
      if (!cmd || running) return false;
      // The project is fixed here; its output goes there even if another one is on screen then.
      const append = (more: string[]) =>
        setByProject((prev) => ({
          ...prev,
          [shown]: [...(prev[shown] ?? [WELCOME]), ...more].slice(-MAX_LINES),
        }));
      setRunning(true);
      append([`$ ${cmd}`]);
      try {
        const out = await window.wovra.m1ExecTerminal(cmd, projectId ?? undefined);
        append([
          ...(out.stdout ? [out.stdout.trimEnd()] : []),
          ...(out.stderr ? [`[stderr] ${out.stderr.trimEnd()}`] : []),
          `[exit ${out.exit_code}]`,
        ]);
      } catch (err) {
        append([`[DENIED] ${errorText(err)}`]);
        onDenied();
      } finally {
        setRunning(false);
      }
      return true;
    },
  };
}

/** What an entry is, by the prefix `useTerminal` gave it. */
function lineKind(line: string): string | undefined {
  if (line.startsWith("$ ")) return "cmd";
  if (line.startsWith("[DENIED]")) return "denied";
  if (line.startsWith("[stderr]")) return "stderr";
  const exit = /^\[exit (-?\d+)\]$/.exec(line);
  if (exit) return exit[1] === "0" ? "exit-ok" : "exit-bad";
  return line.startsWith("Wovra 工作区终端") ? "info" : undefined;
}

export function TerminalPanel({
  terminal,
  ptys,
  workspaceDir,
  projectId,
  projectName,
}: {
  terminal: TerminalState;
  ptys: PtyStore;
  workspaceDir: string;
  projectId: string | null;
  projectName: string | null;
}) {
  const [mode, setMode] = useState<"safe" | "pty">("safe");
  const [input, setInput] = useState("");
  const [ptyInput, setPtyInput] = useState("");
  const [ptyBusy, setPtyBusy] = useState(false);
  const [ptyError, setPtyError] = useState<string | null>(null);
  const ime = useIme();
  const ptyIme = useIme();
  const outRef = useRef<HTMLDivElement | null>(null);
  const ptyRef = useRef<HTMLPreElement | null>(null);
  // Always the terminal of the project on screen. There is no way to reach another one's.
  const view = useSyncExternalStore(ptys.subscribe, () => ptys.view(projectId));
  const pty = view?.pty ?? null;
  const raw = view?.text ?? "";
  const ptyOutput = useMemo(() => plainText(raw), [raw]);

  // Half a command typed for one project must not be sent to another.
  useEffect(() => {
    setInput("");
    setPtyInput("");
    setPtyError(null);
  }, [projectId]);

  // New output is what the user is waiting for.
  useLayoutEffect(() => {
    if (mode === "safe" && outRef.current) {
      outRef.current.scrollTop = outRef.current.scrollHeight;
    } else if (mode === "pty" && ptyRef.current) {
      ptyRef.current.scrollTop = ptyRef.current.scrollHeight;
    }
  }, [mode, terminal.lines, ptyOutput]);

  const submit = () => {
    if (terminal.running || !input.trim()) return;
    void terminal.run(input);
    setInput("");
  };

  const spawnPty = async () => {
    if (projectId === null) return;
    setPtyBusy(true);
    setPtyError(null);
    try {
      const res = await window.wovra.v2PtySpawn({ project_id: projectId, cols: 120, rows: 32 });
      await ptys.opened(projectId, res.pty);
    } catch (err) {
      setPtyError(`终端没有启动：${errorText(err)}`);
    } finally {
      setPtyBusy(false);
    }
  };

  const sendPtyLine = async () => {
    if (!pty?.alive || projectId === null || pty.project_id !== projectId) return;
    const line = ptyInput;
    setPtyInput("");
    setPtyError(null);
    try {
      await window.wovra.v2PtyWrite(pty.pty_id, projectId, encodeBase64(`${line}\n`));
    } catch (err) {
      setPtyError(`没有写入：${errorText(err)}`);
    }
  };

  const killPty = async () => {
    if (!pty || projectId === null) return;
    setPtyError(null);
    try {
      await window.wovra.v2PtyKill(pty.pty_id, projectId);
      ptys.closed(projectId);
    } catch (err) {
      setPtyError(`终端没有关闭：${errorText(err)}`);
    }
  };

  return (
    <div className="wv terminal-pane">
      <div className="terminal-bar">
        <div className="wv-term-title">
          {projectName ?? "工作区"}
          <span className="wv-tag wv-code" title={workspaceDir}>
            {workspaceDir}
          </span>
        </div>
        <div className="v2-term-modes" role="tablist" aria-label="终端模式">
          <button
            role="tab"
            aria-selected={mode === "safe"}
            data-action="terminal-safe-tab"
            onClick={() => setMode("safe")}
          >
            只读命令
          </button>
          <button
            role="tab"
            aria-selected={mode === "pty"}
            data-action="terminal-pty-tab"
            onClick={() => setMode("pty")}
          >
            交互式终端 (PTY)
          </button>
        </div>
        <div className="wv-actions">
          {mode === "safe" ? (
            <>
              <button
                className="wv-btn wv-sm"
                disabled={terminal.running}
                onClick={() => void terminal.run("git status")}
              >
                git status
              </button>
              <button
                className="wv-btn wv-sm wv-danger"
                disabled={terminal.running}
                onClick={() => void terminal.run("cat /etc/passwd")}
              >
                测越权拒绝
              </button>
              <button className="wv-btn wv-sm" onClick={terminal.clear}>
                清空
              </button>
            </>
          ) : (
            <>
              {!pty || !pty.alive ? (
                <button
                  className="wv-btn wv-sm"
                  data-action="pty-spawn"
                  disabled={ptyBusy || projectId === null}
                  onClick={() => void spawnPty()}
                >
                  {ptyBusy ? "启动中…" : "启动 Shell"}
                </button>
              ) : (
                <button
                  className="wv-btn wv-sm wv-danger"
                  data-action="pty-kill"
                  onClick={() => void killPty()}
                >
                  关闭终端
                </button>
              )}
              <button
                className="wv-btn wv-sm"
                onClick={() => projectId !== null && ptys.clear(projectId)}
              >
                清空
              </button>
            </>
          )}
        </div>
      </div>

      {mode === "safe" ? (
        <>
          <div className="terminal-out wv-scrollable" ref={outRef}>
            {terminal.lines.map((line, i) => (
              <div key={i} data-kind={lineKind(line)}>
                {line}
              </div>
            ))}
          </div>
          <div className="terminal-input-row">
            <span className="wv-prompt">$</span>
            <input
              data-input="terminal"
              aria-label="终端命令"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              {...ime.handlers}
              onKeyDown={(e) => {
                if (ime.isSubmit(e)) submit();
              }}
              placeholder="输入工作区内命令，如 git status / ls"
            />
            <button className="wv-btn wv-sm" disabled={terminal.running} onClick={submit}>
              {terminal.running ? "执行中…" : "执行"}
            </button>
          </div>
        </>
      ) : (
        <>
          {ptyError && (
            <div className="v2-warn-line" role="alert" data-pty-error="true">
              {ptyError}
            </div>
          )}
          <pre
            className="terminal-out wv-scrollable v2-pty-pre"
            data-pty-project={pty?.project_id ?? ""}
            data-pty-alive={pty?.alive ?? false}
            ref={ptyRef}
          >
            {ptyOutput ||
              (projectId === null
                ? "先在左侧选择一个项目。"
                : "点击「启动 Shell」在这个项目的目录里打开终端。切到别的项目时它会继续运行。")}
          </pre>
          <div className="terminal-input-row">
            <span className="wv-prompt">&gt;</span>
            <input
              data-input="pty-terminal"
              aria-label="PTY 输入"
              disabled={!pty?.alive}
              value={ptyInput}
              onChange={(e) => setPtyInput(e.target.value)}
              {...ptyIme.handlers}
              onKeyDown={(e) => {
                if (ptyIme.isSubmit(e)) void sendPtyLine();
              }}
              placeholder={pty?.alive ? "输入命令后回车发送…" : "请先启动 Shell"}
            />
            <button
              className="wv-btn wv-sm"
              data-action="pty-send"
              disabled={!pty?.alive}
              onClick={() => void sendPtyLine()}
            >
              发送
            </button>
          </div>
        </>
      )}
    </div>
  );
}

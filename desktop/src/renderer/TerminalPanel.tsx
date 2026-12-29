import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { errorText } from "./errors";
import { useIme } from "./ime";
import { useSlidingIndicator } from "./motion";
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

function readXtermTheme(host: HTMLElement) {
  const cs = getComputedStyle(host);
  const bg = cs.getPropertyValue("--terminal-bg").trim() || "#090c12";
  const fg = cs.getPropertyValue("--terminal-fg").trim() || "#e2ecf8";
  const accent = cs.getPropertyValue("--accent").trim() || "#4f7cff";
  return {
    background: bg,
    foreground: fg,
    cursor: accent,
    cursorAccent: bg,
    selectionBackground: "rgba(79, 124, 255, 0.32)",
    black: "#151b26",
    red: "#f87171",
    green: "#34d399",
    yellow: "#fbbf24",
    blue: "#60a5fa",
    magenta: "#c084fc",
    cyan: "#22d3ee",
    white: "#e2ecf8",
    brightBlack: "#64748b",
    brightRed: "#fca5a5",
    brightGreen: "#6ee7b7",
    brightYellow: "#fcd34d",
    brightBlue: "#93c5fd",
    brightMagenta: "#d8b4fe",
    brightCyan: "#67e8f9",
    brightWhite: "#ffffff",
  };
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
  const [copied, setCopied] = useState(false);
  const ime = useIme();
  const ptyIme = useIme();
  const outRef = useRef<HTMLDivElement | null>(null);
  const xtermHostRef = useRef<HTMLDivElement | null>(null);
  const xtermRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const tabsRef = useRef<HTMLDivElement | null>(null);
  const tabIndicator = useSlidingIndicator(tabsRef, mode);

  // Always the terminal of the project on screen. There is no way to reach another one's.
  const view = useSyncExternalStore(ptys.subscribe, () => ptys.view(projectId));
  const pty = view?.pty ?? null;
  const raw = view?.text ?? "";
  const ptyOutput = useMemo(() => plainText(raw), [raw]);

  // Ref snapshot so xterm event callbacks always verify live project isolation.
  const activeCtxRef = useRef<{ projectId: string | null; ptyId: string | null; alive: boolean }>({
    projectId: null,
    ptyId: null,
    alive: false,
  });
  activeCtxRef.current = {
    projectId,
    ptyId: pty && pty.project_id === projectId ? pty.pty_id : null,
    alive: Boolean(pty?.alive && pty.project_id === projectId),
  };

  // Tracks what has already been written into the mounted xterm instance.
  const writtenRef = useRef<{
    projectId: string | null;
    ptyId: string | null;
    resetGen: number;
    totalChars: number;
  }>({ projectId: null, ptyId: null, resetGen: -1, totalChars: 0 });

  // Half a command typed for one project must not be sent to another.
  useEffect(() => {
    setInput("");
    setPtyInput("");
    setPtyError(null);
  }, [projectId]);

  // Safe mode auto-scroll
  useLayoutEffect(() => {
    if (mode === "safe" && outRef.current) {
      outRef.current.scrollTop = outRef.current.scrollHeight;
    }
  }, [mode, terminal.lines]);

  // Mount & manage the real xterm.js canvas when in PTY mode.
  useEffect(() => {
    if (mode !== "pty") return;
    const host = xtermHostRef.current;
    if (!host) return;

    const term = new Terminal({
      convertEol: true,
      cursorBlink: true,
      cursorStyle: "bar",
      fontFamily:
        getComputedStyle(host).getPropertyValue("--font-term").trim() ||
        '"SF Mono", Menlo, Consolas, monospace',
      fontSize: 12.5,
      lineHeight: 1.4,
      scrollback: 5000,
      theme: readXtermTheme(host),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host);

    xtermRef.current = term;
    fitRef.current = fit;
    writtenRef.current = { projectId: null, ptyId: null, resetGen: -1, totalChars: 0 };

    const safeFitAndResize = () => {
      try {
        fit.fit();
      } catch {
        return;
      }
      const ctx = activeCtxRef.current;
      if (ctx.alive && ctx.projectId && ctx.ptyId && term.cols > 1 && term.rows > 1) {
        void window.wovra
          .v2PtyResize(ctx.ptyId, ctx.projectId, term.cols, term.rows)
          .catch(() => undefined);
      }
    };

    const dataSub = term.onData((data) => {
      const ctx = activeCtxRef.current;
      if (!ctx.alive || !ctx.projectId || !ctx.ptyId) return;
      void window.wovra
        .v2PtyWrite(ctx.ptyId, ctx.projectId, encodeBase64(data))
        .catch((err) => setPtyError(`没有写入：${errorText(err)}`));
    });

    let resizeTimer = 0;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(safeFitAndResize, 60);
    });
    ro.observe(host);
    requestAnimationFrame(safeFitAndResize);

    return () => {
      window.clearTimeout(resizeTimer);
      ro.disconnect();
      dataSub.dispose();
      term.dispose();
      xtermRef.current = null;
      fitRef.current = null;
    };
  }, [mode]);

  // Incrementally stream raw ANSI output from PtyStore into xterm.js, strictly per project.
  useEffect(() => {
    if (mode !== "pty") return;
    const term = xtermRef.current;
    if (!term) return;

    const ptyId = pty && pty.project_id === projectId ? pty.pty_id : null;
    const resetGen = view?.resetGen ?? 0;
    const totalChars = view?.totalChars ?? 0;
    const prev = writtenRef.current;

    if (
      prev.projectId !== projectId ||
      prev.ptyId !== ptyId ||
      prev.resetGen !== resetGen ||
      totalChars < prev.totalChars
    ) {
      term.reset();
      if (raw) {
        term.write(raw);
      } else {
        const hint =
          projectId === null
            ? "\x1b[2m先在左侧选择一个项目。\x1b[0m"
            : "\x1b[2m点击「启动 Shell」在这个项目的目录里打开交互式终端。切到别的项目时它会继续运行。\x1b[0m";
        term.write(hint);
      }
      writtenRef.current = { projectId, ptyId, resetGen, totalChars };
      // Fit and sync PTY size once a newly opened PTY binds to xterm.
      if (pty?.alive && projectId && ptyId) {
        try {
          fitRef.current?.fit();
          if (term.cols > 1 && term.rows > 1) {
            void window.wovra
              .v2PtyResize(ptyId, projectId, term.cols, term.rows)
              .catch(() => undefined);
          }
        } catch {
          // ignore fit while hidden
        }
      }
      return;
    }

    if (totalChars > prev.totalChars) {
      const delta = totalChars - prev.totalChars;
      if (delta <= raw.length) {
        term.write(raw.slice(raw.length - delta));
      } else {
        term.reset();
        term.write(raw);
      }
      writtenRef.current = { projectId, ptyId, resetGen, totalChars };
    }
  }, [mode, projectId, pty, raw, view?.resetGen, view?.totalChars]);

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
      const cols = Math.max(40, xtermRef.current?.cols ?? 120);
      const rows = Math.max(10, xtermRef.current?.rows ?? 32);
      const res = await window.wovra.v2PtySpawn({ project_id: projectId, cols, rows });
      await ptys.opened(projectId, res.pty);
      xtermRef.current?.focus();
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

  const copyAllPty = () => {
    const term = xtermRef.current;
    let text = ptyOutput;
    if (term) {
      term.selectAll();
      const selected = term.getSelection();
      if (selected) text = selected;
      term.clearSelection();
    }
    void navigator.clipboard?.writeText(text).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1400);
      },
      () => undefined
    );
  };

  return (
    <div className="wv terminal-pane" data-terminal-engine="xterm">
      <div className="terminal-bar">
        <div className="wv-term-title">
          <span className="wv-term-name" title={projectName ?? "工作区"}>
            {projectName ?? "工作区"}
          </span>
          <span className="wv-tag wv-code" title={workspaceDir}>
            {workspaceDir}
          </span>
        </div>
        <div className="terminal-bar-controls">
          <div className="v2-term-modes motion-segmented" role="tablist" aria-label="终端模式" ref={tabsRef}>
            <span className="motion-indicator" style={tabIndicator} aria-hidden="true" />
            <button
              type="button"
              role="tab"
              aria-selected={mode === "safe"}
              data-action="terminal-safe-tab"
              onClick={() => setMode("safe")}
            >
              只读命令
            </button>
            <button
              type="button"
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
                  type="button"
                  className="wv-btn wv-sm"
                  disabled={terminal.running}
                  onClick={() => void terminal.run("git status")}
                >
                  git status
                </button>
                <button
                  type="button"
                  className="wv-btn wv-sm wv-danger"
                  disabled={terminal.running}
                  onClick={() => void terminal.run("cat /etc/passwd")}
                >
                  测越权拒绝
                </button>
                <button type="button" className="wv-btn wv-sm" onClick={terminal.clear}>
                  清空
                </button>
              </>
            ) : (
              <>
                {!pty || !pty.alive ? (
                  <button
                    type="button"
                    className="wv-btn wv-sm wv-primary"
                    data-action="pty-spawn"
                    disabled={ptyBusy || projectId === null}
                    onClick={() => void spawnPty()}
                  >
                    {ptyBusy ? "启动中…" : "启动 Shell"}
                  </button>
                ) : (
                  <button
                    type="button"
                    className="wv-btn wv-sm wv-danger"
                    data-action="pty-kill"
                    onClick={() => void killPty()}
                  >
                    关闭终端
                  </button>
                )}
                <button
                  type="button"
                  className="wv-btn wv-sm"
                  data-action="pty-copy"
                  disabled={!raw}
                  onClick={copyAllPty}
                >
                  {copied ? "已复制" : "全选复制"}
                </button>
                <button
                  type="button"
                  className="wv-btn wv-sm"
                  onClick={() => projectId !== null && ptys.clear(projectId)}
                >
                  清空
                </button>
              </>
            )}
          </div>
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
            <button type="button" className="wv-btn wv-sm" disabled={terminal.running} onClick={submit}>
              {terminal.running ? "执行中…" : "执行"}
            </button>
          </div>
        </>
      ) : (
        <>
          {view?.gapBanner && (
            <div className="host-note" role="status" data-pty-gap="true">
              {view.gapBanner}
            </div>
          )}
          {ptyError && (
            <div className="v2-warn-line" role="alert" data-pty-error="true">
              {ptyError}
            </div>
          )}
          <div
            className="xterm-stage"
            data-pty-engine="xterm"
            data-pty-project={pty?.project_id ?? ""}
            data-pty-alive={String(Boolean(pty?.alive))}
            onClick={() => xtermRef.current?.focus()}
          >
            <div className="xterm-host" ref={xtermHostRef} />
            {/* Screen-reader & plain-text mirror synced strictly to the active project's PTY */}
            <pre
              className="sr-only v2-pty-pre"
              aria-live="off"
              data-pty-project={pty?.project_id ?? ""}
              data-pty-alive={String(Boolean(pty?.alive))}
            >
              {ptyOutput}
            </pre>
          </div>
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
              placeholder={
                pty?.alive
                  ? "可直接点击上方终端键入，或在此输入命令行回车发送…"
                  : "请先启动 Shell"
              }
            />
            <button
              type="button"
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

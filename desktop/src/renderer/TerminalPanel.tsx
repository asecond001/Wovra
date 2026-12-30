import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { withScopedStyleNonce } from "./cspNonce";
import { errorText } from "./errors";
import { useIme } from "./ime";
import { useSlidingIndicator } from "./motion";
import { encodeBase64, plainText, type PtyStore } from "./ptyStore";
import "./panels.css";

const MAX_LINES = 200;
const WELCOME = "Wovra 工作区终端：只执行固定的只读 / 工作区安全命令，不经过 shell。";
const NO_PROJECT = "";

/** Must match `desktop/src/main/ipc.ts` v2PtyResize bounds (`20..400` cols, `5..200` rows). */
export const PTY_MIN_COLS = 20;
export const PTY_MAX_COLS = 400;
export const PTY_MIN_ROWS = 5;
export const PTY_MAX_ROWS = 200;

export function clampPtySize(cols: number, rows: number): { cols: number; rows: number } {
  return {
    cols: Math.min(PTY_MAX_COLS, Math.max(PTY_MIN_COLS, Math.round(cols))),
    rows: Math.min(PTY_MAX_ROWS, Math.max(PTY_MIN_ROWS, Math.round(rows))),
  };
}

/** Reads visible + scrollback text directly from xterm.js's active buffer. */
function readXtermBufferText(term: Terminal): string {
  const buf = term.buffer.active;
  const lines: string[] = [];
  for (let i = 0; i < buf.length; i++) {
    const line = buf.getLine(i);
    if (!line) continue;
    const text = line.translateToString(true);
    if (line.isWrapped && lines.length > 0) {
      lines[lines.length - 1] += text;
    } else {
      lines.push(text);
    }
  }
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines.join("\n");
}

export interface TerminalState {
  lines: string[];
  running: boolean;
  run(command: string): Promise<boolean>;
  clear(): void;
}

function normalizeScopeDir(dir: string | null | undefined): string {
  if (!dir) return "";
  return dir.replace(/\/+$/, "") || "/";
}

/**
 * Read-only commands of the active `(projectId, worktreeDir)` on screen. Isolates output
 * history per worktree so switching worktrees inside the same project never mixes command output (P2 #5),
 * and rejects responses whose backend `work_dir` diverges from the requested worktree (Round 5 P2 #4).
 */
export function useTerminal(
  projectId: string | null,
  sessionId: string | null,
  worktreeDir: string | null,
  onDenied: () => void,
  onWorkDirMismatch?: (returnedWorkDir: string) => void
): TerminalState {
  const [running, setRunning] = useState(false);
  const [byScope, setByScope] = useState<Record<string, string[]>>({});
  const shown = `${projectId ?? NO_PROJECT}::${worktreeDir ?? ""}`;

  return {
    lines: byScope[shown] ?? [WELCOME],
    running,
    clear: () => setByScope((prev) => ({ ...prev, [shown]: [] })),
    run: async (command) => {
      const cmd = command.trim();
      if (!cmd || running) return false;
      const append = (more: string[]) =>
        setByScope((prev) => ({
          ...prev,
          [shown]: [...(prev[shown] ?? [WELCOME]), ...more].slice(-MAX_LINES),
        }));
      setRunning(true);
      append([`$ ${cmd}`]);
      try {
        const out = await window.wovra.m1ExecTerminal(
          cmd,
          projectId ?? undefined,
          projectId && sessionId ? sessionId : undefined
        );
        if (
          out.work_dir &&
          worktreeDir &&
          normalizeScopeDir(out.work_dir) !== normalizeScopeDir(worktreeDir)
        ) {
          append([`[工作树已变更 (${out.work_dir})，已丢弃跨目录输出并同步会话]`]);
          onWorkDirMismatch?.(out.work_dir);
          return false;
        }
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
  worktreeDir,
  projectId,
  projectName,
}: {
  terminal: TerminalState;
  ptys: PtyStore;
  workspaceDir: string;
  /** Active session's worktree directory where read-only safe commands execute (P2 #5). */
  worktreeDir?: string | null;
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
  const tabsRef = useRef<HTMLDivElement | null>(null);
  const tabIndicator = useSlidingIndicator(tabsRef, mode);

  // Always the terminal of the project on screen. There is no way to reach another one's.
  const view = useSyncExternalStore(ptys.subscribe, () => ptys.view(projectId));
  const pty = view && view.pty.project_id === projectId ? view.pty : null;
  const activePtyId = pty?.pty_id ?? null;
  const activeResetGen = pty ? (view?.resetGen ?? 0) : 0;
  const raw = pty ? (view?.text ?? "") : "";
  const totalChars = pty ? (view?.totalChars ?? 0) : 0;
  const ptyAlive = Boolean(pty?.alive);
  const ptyOutput = useMemo(() => plainText(raw), [raw]);

  // Ref for live alive status ONLY (never swaps projectId/ptyId across instances!).
  const aliveRef = useRef(ptyAlive);
  aliveRef.current = ptyAlive;

  // Snapshot of initial buffer at the moment a new `(projectId, activePtyId, activeResetGen)` mounts.
  const initialRawRef = useRef({ raw, totalChars });
  initialRawRef.current = { raw, totalChars };

  // Tracks what has already been written into the currently mounted xterm instance.
  const writtenCharsRef = useRef(0);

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

  // Strict `(projectId, activePtyId, activeResetGen)` xterm lifecycle:
  // switching projects, spawning a new PTY, or clearing ALWAYS disposes the old Terminal
  // and creates a fresh isolated instance with immutable `(boundProjectId, boundPtyId)`.
  useEffect(() => {
    if (mode !== "pty") return;
    const host = xtermHostRef.current;
    if (!host) return;

    const boundProjectId = projectId;
    const boundPtyId = activePtyId;
    let disposed = false;
    let replaying = false;
    let resizeTimer = 0;
    let retryTimer = 0;
    let resizeGen = 0;
    let rafId = 0;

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
    // Attach document's per-response CSP nonce ONLY while xterm creates its style tags.
    withScopedStyleNonce(() => {
      term.open(host);
    });
    xtermRef.current = term;

    const sendResize = (cols: number, rows: number, attempt = 0, gen?: number) => {
      const myGen = gen ?? ++resizeGen;
      if (attempt === 0) {
        // Cancel any pending stale retry whenever a newer size arrives (P2 #6).
        window.clearTimeout(retryTimer);
        retryTimer = 0;
      }
      if (disposed || !aliveRef.current || !boundProjectId || !boundPtyId || myGen !== resizeGen) {
        return;
      }
      const clamped = clampPtySize(cols, rows);
      void window.wovra
        .v2PtyResize(boundPtyId, boundProjectId, clamped.cols, clamped.rows)
        .catch(() => {
          // Drop late failures belonging to a superseded resize generation!
          if (!disposed && aliveRef.current && attempt < 1 && myGen === resizeGen) {
            window.clearTimeout(retryTimer);
            retryTimer = window.setTimeout(() => sendResize(cols, rows, attempt + 1, myGen), 180);
          }
        });
    };

    const safeFitAndResize = () => {
      if (disposed) return;
      try {
        withScopedStyleNonce(() => fit.fit());
      } catch {
        return;
      }
      sendResize(term.cols, term.rows);
    };

    // Replay initial scrollback for THIS `(boundProjectId, boundPtyId)` while suppressing onData echo.
    const snap = initialRawRef.current;
    writtenCharsRef.current = snap.totalChars;
    if (snap.raw) {
      replaying = true;
      term.write(snap.raw, () => {
        replaying = false;
      });
    } else if (boundPtyId && aliveRef.current) {
      // Cleared while PTY is still alive: never mislead the user into thinking Shell stopped (P2 #12).
      term.write("\x1b[2m屏幕已清空（Shell 仍在运行，直接键入即可继续）。\x1b[0m\r\n");
    } else {
      const hint =
        boundProjectId === null
          ? "\x1b[2m先在左侧选择一个项目。\x1b[0m"
          : "\x1b[2m点击「启动 Shell」在这个项目的目录里打开交互式终端。切到别的项目时它会继续运行。\x1b[0m";
      term.write(hint);
    }

    // Input closure is immutably bound to `(boundProjectId, boundPtyId)` and suppressed during replay.
    const dataSub = term.onData((data) => {
      if (disposed || replaying || !aliveRef.current || !boundProjectId || !boundPtyId) return;
      void window.wovra
        .v2PtyWrite(boundPtyId, boundProjectId, encodeBase64(data))
        .catch((err) => {
          if (!disposed) setPtyError(`没有写入：${errorText(err)}`);
        });
    });

    const ro = new ResizeObserver(() => {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(safeFitAndResize, 60);
    });
    ro.observe(host);
    rafId = window.requestAnimationFrame(safeFitAndResize);

    return () => {
      disposed = true;
      window.clearTimeout(resizeTimer);
      window.clearTimeout(retryTimer);
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
      dataSub.dispose();
      term.dispose();
      if (xtermRef.current === term) xtermRef.current = null;
      host.replaceChildren();
    };
  }, [mode, projectId, activePtyId, activeResetGen]);

  // Append only incremental deltas into the currently mounted `(projectId, activePtyId, activeResetGen)` instance.
  useEffect(() => {
    if (mode !== "pty" || !activePtyId) return;
    const term = xtermRef.current;
    if (!term) return;
    const prevChars = writtenCharsRef.current;
    if (totalChars <= prevChars) return;
    const delta = totalChars - prevChars;
    writtenCharsRef.current = totalChars;
    if (delta <= raw.length) {
      term.write(raw.slice(raw.length - delta));
    } else {
      // Burst exceeded store ring buffer: rewrite latest ring contents cleanly.
      term.clear();
      term.write(raw);
    }
  }, [mode, activePtyId, raw, totalChars]);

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
      const sized = clampPtySize(xtermRef.current?.cols ?? 120, xtermRef.current?.rows ?? 32);
      const res = await window.wovra.v2PtySpawn({
        project_id: projectId,
        cols: sized.cols,
        rows: sized.rows,
      });
      await ptys.opened(projectId, res.pty);
      requestAnimationFrame(() => xtermRef.current?.focus());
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
    const text = term ? readXtermBufferText(term) : ptyOutput;
    const markCopied = () => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    };
    const fallbackCopy = () => {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "true");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        ta.style.pointerEvents = "none";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        if (ok) markCopied();
      } catch {
        // Ignore clipboard failure when OS denies access.
      }
    };
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text).then(markCopied, fallbackCopy);
    } else {
      fallbackCopy();
    }
  };

  const safeDir = worktreeDir || workspaceDir;
  const displayedCwd = mode === "safe" ? safeDir : (pty?.cwd || workspaceDir);

  return (
    <div className="wv terminal-pane" data-terminal-engine="xterm">
      <div className="terminal-bar">
        <div className="wv-term-title">
          <span className="wv-term-name" title={projectName ?? "工作区"}>
            {projectName ?? "工作区"}
          </span>
          <span className="wv-tag wv-code" data-terminal-cwd={displayedCwd} title={displayedCwd}>
            {displayedCwd}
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
            data-pty-id={activePtyId ?? ""}
            data-pty-alive={String(ptyAlive)}
            onClick={() => xtermRef.current?.focus()}
          >
            <div className="xterm-host" ref={xtermHostRef} />
          </div>
          <div className="terminal-input-row">
            <span className="wv-prompt">&gt;</span>
            <input
              data-input="pty-terminal"
              aria-label="PTY 输入"
              disabled={!ptyAlive}
              value={ptyInput}
              onChange={(e) => setPtyInput(e.target.value)}
              {...ptyIme.handlers}
              onKeyDown={(e) => {
                if (ptyIme.isSubmit(e)) void sendPtyLine();
              }}
              placeholder={
                ptyAlive
                  ? "可直接点击上方终端键入，或在此输入命令行回车发送…"
                  : "请先启动 Shell"
              }
            />
            <button
              type="button"
              className="wv-btn wv-sm"
              data-action="pty-send"
              disabled={!ptyAlive}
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

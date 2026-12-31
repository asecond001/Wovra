import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { withScopedStyleNonce } from "./cspNonce";
import { errorText } from "./errors";
import { verifyV2ResponseWorkDir } from "./gitState";
import { useIme } from "./ime";
import { encodeBase64, plainText, type PtyStore } from "./ptyStore";
import "./panels.css";

const MAX_LINES = 200;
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

/**
 * Read-only fallback commands of the active `(projectId, worktreeDir)` on screen.
 * Isolates output history per worktree and requires a matching `work_dir` on v2 responses.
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
    lines: byScope[shown] ?? [],
    running,
    clear: () => setByScope((prev) => ({ ...prev, [shown]: [] })),
    run: async (command) => {
      const cmd = command.trim();
      if (!cmd || running) return false;
      const append = (more: string[]) =>
        setByScope((prev) => ({
          ...prev,
          [shown]: [...(prev[shown] ?? []), ...more].slice(-MAX_LINES),
        }));
      setRunning(true);
      append([`$ ${cmd}`]);
      try {
        const out = await window.wovra.m1ExecTerminal(
          cmd,
          projectId ?? undefined,
          projectId && sessionId ? sessionId : undefined
        );
        if (projectId !== null) {
          const dirCheck = verifyV2ResponseWorkDir(out, worktreeDir);
          if (!dirCheck.ok) {
            append(["目录校验不一致，已丢弃结果并重新同步"]);
            onWorkDirMismatch?.(dirCheck.returned);
            return false;
          }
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

function lineKind(line: string): string | undefined {
  if (line.startsWith("$ ")) return "cmd";
  if (line.startsWith("[DENIED]")) return "denied";
  if (line.startsWith("[stderr]")) return "stderr";
  const exit = /^\[exit (-?\d+)\]$/.exec(line);
  if (exit) return exit[1] === "0" ? "exit-ok" : "exit-bad";
  return undefined;
}

function readXtermTheme(host: HTMLElement) {
  const cs = getComputedStyle(host);
  const bg = cs.getPropertyValue("--terminal-bg").trim() || "#090c12";
  const fg = cs.getPropertyValue("--terminal-fg").trim() || "#e2ecf8";
  const accent = cs.getPropertyValue("--accent").trim() || "#4f7cff";
  const ring = cs.getPropertyValue("--accent-ring").trim() || "rgba(79, 124, 255, 0.32)";
  return {
    background: bg,
    foreground: fg,
    cursor: accent,
    cursorAccent: bg,
    selectionBackground: ring,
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
  worktreeDir?: string | null;
  projectId: string | null;
  projectName: string | null;
}) {
  const [fallbackSafe, setFallbackSafe] = useState(false);
  const [ptyUnavailable, setPtyUnavailable] = useState(false);
  const [input, setInput] = useState("");
  const [ptyInput, setPtyInput] = useState("");
  const [ptyBusy, setPtyBusy] = useState(false);
  const [ptyError, setPtyError] = useState<{ summary: string; detail: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const ime = useIme();
  const ptyIme = useIme();
  const outRef = useRef<HTMLDivElement | null>(null);
  const xtermHostRef = useRef<HTMLDivElement | null>(null);
  const xtermRef = useRef<Terminal | null>(null);

  // Always the terminal of the project on screen. There is no way to reach another one's.
  const view = useSyncExternalStore(ptys.subscribe, () => ptys.view(projectId));
  const pty = view && view.pty.project_id === projectId ? view.pty : null;
  const activePtyId = pty?.pty_id ?? null;
  const activeResetGen = pty ? (view?.resetGen ?? 0) : 0;
  const raw = pty ? (view?.text ?? "") : "";
  const totalChars = pty ? (view?.totalChars ?? 0) : 0;
  const ptyAlive = Boolean(pty?.alive);
  const ptyOutput = useMemo(() => plainText(raw), [raw]);

  const aliveRef = useRef(ptyAlive);
  aliveRef.current = ptyAlive;

  const initialRawRef = useRef({ raw, totalChars });
  initialRawRef.current = { raw, totalChars };

  const writtenCharsRef = useRef(0);

  // Half a command typed for one project or worktree must not be sent to another.
  useEffect(() => {
    setInput("");
    setPtyInput("");
    setPtyError(null);
    setPtyUnavailable(false);
    setFallbackSafe(false);
  }, [projectId]);

  useEffect(() => {
    setInput("");
  }, [worktreeDir]);

  useLayoutEffect(() => {
    if (fallbackSafe && outRef.current) {
      outRef.current.scrollTop = outRef.current.scrollHeight;
    }
  }, [fallbackSafe, terminal.lines]);

  // Strict `(projectId, activePtyId, activeResetGen)` xterm lifecycle:
  // switching projects, spawning a new PTY, or clearing ALWAYS disposes the old Terminal
  // and creates a fresh isolated instance with immutable `(boundProjectId, boundPtyId)`.
  useEffect(() => {
    if (fallbackSafe) return;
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
      lineHeight: 1.45,
      scrollback: 5000,
      theme: readXtermTheme(host),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    withScopedStyleNonce(() => {
      term.open(host);
    });
    xtermRef.current = term;

    const sendResize = (cols: number, rows: number, attempt = 0, gen?: number) => {
      const myGen = gen ?? ++resizeGen;
      if (attempt === 0) {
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

    const snap = initialRawRef.current;
    writtenCharsRef.current = snap.totalChars;
    if (snap.raw) {
      replaying = true;
      term.write(snap.raw, () => {
        replaying = false;
      });
    }

    const dataSub = term.onData((data) => {
      if (disposed || replaying || !aliveRef.current || !boundProjectId || !boundPtyId) return;
      void window.wovra
        .v2PtyWrite(boundPtyId, boundProjectId, encodeBase64(data))
        .catch((err) => {
          if (!disposed) {
            setPtyError({ summary: "输入未能写入终端", detail: errorText(err) });
          }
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
  }, [fallbackSafe, projectId, activePtyId, activeResetGen]);

  // Append only incremental deltas into the currently mounted `(projectId, activePtyId, activeResetGen)` instance.
  useEffect(() => {
    if (fallbackSafe || !activePtyId) return;
    const term = xtermRef.current;
    if (!term) return;
    const prevChars = writtenCharsRef.current;
    if (totalChars <= prevChars) return;
    const delta = totalChars - prevChars;
    writtenCharsRef.current = totalChars;
    if (delta <= raw.length) {
      term.write(raw.slice(raw.length - delta));
    } else {
      term.clear();
      term.write(raw);
    }
  }, [fallbackSafe, activePtyId, raw, totalChars]);

  const submitSafe = () => {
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
      setPtyUnavailable(false);
      setFallbackSafe(false);
      await ptys.opened(projectId, res.pty);
      requestAnimationFrame(() => xtermRef.current?.focus());
    } catch (err) {
      setPtyUnavailable(true);
      setPtyError({ summary: "交互终端不可用，可重试或改用只读命令", detail: errorText(err) });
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
      setPtyError({ summary: "命令未能发送到终端", detail: errorText(err) });
    }
  };

  const killPty = async () => {
    if (!pty || projectId === null) return;
    setPtyError(null);
    try {
      await window.wovra.v2PtyKill(pty.pty_id, projectId);
      ptys.closed(projectId);
    } catch (err) {
      setPtyError({ summary: "未能关闭终端", detail: errorText(err) });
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

  return (
    <div
      className="wv terminal-pane"
      data-terminal-engine="xterm"
      data-terminal-cwd={worktreeDir ?? workspaceDir}
    >
      <div className="terminal-bar">
        <div className="wv-term-title">
          <span className="wv-term-name">{projectName ?? "终端"}</span>
          {fallbackSafe && <span className="wv-pill">只读命令</span>}
        </div>
        <div className="terminal-bar-controls">
          <div className="wv-actions">
            {fallbackSafe ? (
              <>
                <button
                  type="button"
                  className="wv-btn wv-sm"
                  data-action="terminal-retry-pty"
                  disabled={ptyBusy || projectId === null}
                  onClick={() => {
                    setFallbackSafe(false);
                    void spawnPty();
                  }}
                >
                  重试终端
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
                    {ptyBusy ? "启动中" : "启动终端"}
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
                  {copied ? "已复制" : "复制"}
                </button>
                <button
                  type="button"
                  className="wv-btn wv-sm"
                  disabled={!raw}
                  onClick={() => projectId !== null && ptys.clear(projectId)}
                >
                  清空
                </button>
              </>
            )}
          </div>
        </div>
      </div>

      {fallbackSafe ? (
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
              aria-label="只读命令"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              {...ime.handlers}
              onKeyDown={(e) => {
                if (ime.isSubmit(e)) submitSafe();
              }}
              placeholder="输入命令"
            />
            <button type="button" className="wv-btn wv-sm" disabled={terminal.running} onClick={submitSafe}>
              {terminal.running ? "运行中" : "运行"}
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
            <div className="v2-warn-line terminal-error-bar" role="alert" data-pty-error="true">
              <div className="terminal-error-head">
                <span>{ptyError.summary}</span>
                {ptyUnavailable && (
                  <button
                    type="button"
                    className="wv-btn wv-sm"
                    data-action="terminal-fallback-safe"
                    onClick={() => setFallbackSafe(true)}
                  >
                    改用只读命令
                  </button>
                )}
              </div>
              <details>
                <summary>详情</summary>
                <code>{ptyError.detail}</code>
              </details>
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
              aria-label="终端输入"
              disabled={!ptyAlive}
              value={ptyInput}
              onChange={(e) => setPtyInput(e.target.value)}
              {...ptyIme.handlers}
              onKeyDown={(e) => {
                if (ptyIme.isSubmit(e)) void sendPtyLine();
              }}
              placeholder={ptyAlive ? "输入命令" : "启动终端后输入"}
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

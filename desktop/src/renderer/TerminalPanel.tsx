import { useLayoutEffect, useRef, useState } from "react";
import { errorText } from "./errors";
import { useIme } from "./ime";
import "./panels.css";

const MAX_LINES = 200;

export interface TerminalState {
  lines: string[];
  running: boolean;
  run(command: string): Promise<boolean>;
  clear(): void;
}

/** Output is kept above the layout tree so hiding the terminal does not lose it. */
export function useTerminal(onDenied: () => void): TerminalState {
  const [running, setRunning] = useState(false);
  const [lines, setLines] = useState<string[]>([
    "Wovra 工作区终端：只执行固定的只读 / 工作区安全命令，不经过 shell。",
  ]);
  const append = (more: string[]) => setLines((prev) => [...prev, ...more].slice(-MAX_LINES));

  return {
    lines,
    running,
    clear: () => setLines([]),
    run: async (command) => {
      const cmd = command.trim();
      if (!cmd || running) return false;
      setRunning(true);
      append([`$ ${cmd}`]);
      try {
        const out = await window.wovra.m1ExecTerminal(cmd);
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
  workspaceDir,
}: {
  terminal: TerminalState;
  workspaceDir: string;
}) {
  const [input, setInput] = useState("");
  const ime = useIme();
  const outRef = useRef<HTMLDivElement | null>(null);

  // New output is what the user is waiting for.
  useLayoutEffect(() => {
    const el = outRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [terminal.lines]);

  const submit = () => {
    if (terminal.running || !input.trim()) return;
    void terminal.run(input);
    setInput("");
  };

  return (
    <div className="wv terminal-pane">
      <div className="terminal-bar">
        <div className="wv-term-title">
          工作区终端
          <span className="wv-tag wv-code" title={workspaceDir}>
            {workspaceDir}
          </span>
        </div>
        <div className="wv-actions">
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
        </div>
      </div>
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
    </div>
  );
}

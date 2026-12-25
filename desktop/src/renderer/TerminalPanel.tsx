import { useState } from "react";
import { errorText } from "./errors";
import { useIme } from "./ime";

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

export function TerminalPanel({
  terminal,
  workspaceDir,
}: {
  terminal: TerminalState;
  workspaceDir: string;
}) {
  const [input, setInput] = useState("");
  const ime = useIme();

  const submit = () => {
    if (terminal.running || !input.trim()) return;
    void terminal.run(input);
    setInput("");
  };

  return (
    <div className="terminal-pane">
      <div className="terminal-bar">
        <span>工作区终端 ({workspaceDir})</span>
        <div className="actions">
          <button disabled={terminal.running} onClick={() => void terminal.run("git status")}>
            git status
          </button>
          <button
            className="danger"
            disabled={terminal.running}
            onClick={() => void terminal.run("cat /etc/passwd")}
          >
            测越权拒绝
          </button>
          <button onClick={terminal.clear}>清空</button>
        </div>
      </div>
      <div className="terminal-out">
        {terminal.lines.map((line, i) => (
          <div key={i}>{line}</div>
        ))}
      </div>
      <div className="terminal-input-row">
        <span className="meta">$</span>
        <input
          data-input="terminal"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          {...ime.handlers}
          onKeyDown={(e) => {
            if (ime.isSubmit(e)) submit();
          }}
          placeholder="输入工作区内命令（如 git status / ls）..."
        />
        <button disabled={terminal.running} onClick={submit}>
          {terminal.running ? "执行中…" : "执行"}
        </button>
      </div>
    </div>
  );
}

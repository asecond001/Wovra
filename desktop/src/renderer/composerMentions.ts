import type { V2EffortLevel, V2HarnessId, V2ModelAlias, V2RuntimeCatalog } from "../shared/types";

export interface MentionTrigger {
  kind: "mention" | "slash-model";
  /** Start offset of the trigger token (including `@` or `/model`). */
  start: number;
  /** End offset (current cursor). */
  end: number;
  /** Query string typed after `@` or `/model `. */
  query: string;
}

export interface MentionCandidate {
  id: string;
  kind: "alias" | "file";
  label: string;
  detail: string;
  insertText: string;
  alias?: V2ModelAlias;
}

/**
 * Detects whether the cursor is currently inside an `@alias`/`@file` mention
 * or a `/model <query>` slash command at the start of the composer.
 */
export function detectMentionTrigger(text: string, cursor: number): MentionTrigger | null {
  const before = text.slice(0, cursor);

  // `/model` or `/model <query>` when it's the sole command being typed
  const slashMatch = /^\/model(?:\s+([^\n]*))?$/i.exec(before);
  if (slashMatch) {
    return {
      kind: "slash-model",
      start: 0,
      end: cursor,
      query: (slashMatch[1] ?? "").trim(),
    };
  }

  // `@query` preceded by start-of-string or whitespace
  const mentionMatch = /(?:^|[\s(])@([^\s@]*)$/.exec(before);
  if (mentionMatch) {
    const query = mentionMatch[1] ?? "";
    const start = cursor - query.length - 1;
    return { kind: "mention", start, end: cursor, query };
  }

  return null;
}

/** Ranks alias and file candidates matching `query`. */
export function buildMentionCandidates(
  query: string,
  aliases: V2ModelAlias[],
  files: string[],
  mode: "mention" | "slash-model" = "mention"
): MentionCandidate[] {
  const q = query.trim().toLowerCase();
  const out: MentionCandidate[] = [];

  for (const a of aliases) {
    const hay = `${a.alias} ${a.harness} ${a.model_id} ${a.description}`.toLowerCase();
    if (!q || hay.includes(q)) {
      out.push({
        id: `alias:${a.alias}`,
        kind: "alias",
        label: `@${a.alias}`,
        detail: `${a.harness} · ${a.model_id}${a.effort ? ` (${a.effort})` : ""}`,
        insertText: `@${a.alias} `,
        alias: a,
      });
    }
  }

  if (mode === "mention") {
    const uniqueFiles = [...new Set(files.filter(Boolean))];
    for (const file of uniqueFiles) {
      if (!q || file.toLowerCase().includes(q)) {
        out.push({
          id: `file:${file}`,
          kind: "file",
          label: file,
          detail: "工作区文件",
          insertText: `@${file} `,
        });
      }
    }
  }

  // Exact prefix matches float to the top
  if (q) {
    out.sort((a, b) => {
      const aPrefix = a.label.toLowerCase().replace(/^@/, "").startsWith(q) ? 0 : 1;
      const bPrefix = b.label.toLowerCase().replace(/^@/, "").startsWith(q) ? 0 : 1;
      if (aPrefix !== bPrefix) return aPrefix - bPrefix;
      return a.kind === b.kind ? a.label.localeCompare(b.label) : a.kind === "alias" ? -1 : 1;
    });
  }

  return out.slice(0, 12);
}

/** Replaces the trigger range with the chosen insertion and computes the next cursor position. */
export function applyMention(
  text: string,
  trigger: MentionTrigger,
  insertText: string
): { text: string; cursor: number } {
  const head = text.slice(0, trigger.start);
  const tail = text.slice(trigger.end);
  const next = head + insertText + tail;
  return { text: next, cursor: head.length + insertText.length };
}

export interface SlashModelCommand {
  query: string;
  matchedAlias?: V2ModelAlias;
  matchedModel?: { harness: V2HarnessId; model_id: string; effort?: V2EffortLevel };
}

/** Parses `/model <target>` submitted in the composer. Returns null for regular messages. */
export function parseSlashModelCommand(
  text: string,
  catalog: V2RuntimeCatalog | null | undefined
): SlashModelCommand | null {
  const trimmed = text.trim();
  const match = /^\/model(?:\s+(.+))?$/i.exec(trimmed);
  if (!match) return null;
  const query = (match[1] ?? "").trim().replace(/^@/, "");
  if (!query) return { query: "" };

  const qLower = query.toLowerCase();
  const alias = catalog?.aliases.find((a) => a.alias.toLowerCase() === qLower);
  if (alias) {
    return {
      query,
      matchedAlias: alias,
      matchedModel: {
        harness: alias.harness,
        model_id: alias.model_id,
        ...(alias.effort ? { effort: alias.effort } : {}),
      },
    };
  }

  const model = catalog?.models.find(
    (m) =>
      m.model_id.toLowerCase() === qLower ||
      m.display_name.toLowerCase() === qLower ||
      `${m.harness}/${m.model_id}`.toLowerCase() === qLower
  );
  if (model) {
    return {
      query,
      matchedModel: {
        harness: model.harness,
        model_id: model.model_id,
        ...(model.default_effort ? { effort: model.default_effort } : {}),
      },
    };
  }

  return { query };
}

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
 * or a line-1 `/model <token>` slash command (never triggers on later lines or after
 * trailing inline body text following the model token).
 */
export function detectMentionTrigger(text: string, cursor: number): MentionTrigger | null {
  const before = text.slice(0, cursor);

  // Only recognize `/model` when it is at the very start of line 1 (no newline before cursor)
  // and the user has typed at most one target token (no space after the token).
  if (!before.includes("\n")) {
    const slashMatch = /^\/model(?:\s+([^\s\n]*))?$/i.exec(before);
    if (slashMatch) {
      return {
        kind: "slash-model",
        start: 0,
        end: cursor,
        query: (slashMatch[1] ?? "").trim(),
      };
    }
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

  if (q) {
    out.sort((a, b) => {
      const aNorm = a.label.toLowerCase().replace(/^@/, "");
      const bNorm = b.label.toLowerCase().replace(/^@/, "");
      const aExact = aNorm === q ? 0 : aNorm.startsWith(q) ? 1 : 2;
      const bExact = bNorm === q ? 0 : bNorm.startsWith(q) ? 1 : 2;
      if (aExact !== bExact) return aExact - bExact;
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

/**
 * Strips ONLY the `/model <token>` command prefix (preserving any trailing inline text on line 1
 * as well as any subsequent lines). If the entire first line is purely the command with no
 * trailing text, strips the line break too so the next line starts cleanly at position 0.
 */
export function stripSlashModelPrefix(text: string, triggerEnd?: number): string {
  const nl = text.indexOf("\n");
  const firstLine = nl === -1 ? text : text.slice(0, nl);
  const restLines = nl === -1 ? "" : text.slice(nl + 1);

  if (triggerEnd !== undefined && triggerEnd >= 0 && triggerEnd <= firstLine.length) {
    const inlineAfter = firstLine.slice(triggerEnd).replace(/^\s+/, "");
    if (inlineAfter) {
      return restLines ? `${inlineAfter}\n${restLines}` : inlineAfter;
    }
    return restLines;
  }

  const m = /^\/model(?:\s+\S+)?[ \t]*(.*)$/i.exec(firstLine);
  if (!m) return text;
  const inlineAfter = (m[1] ?? "").trimStart();
  if (inlineAfter) {
    return restLines ? `${inlineAfter}\n${restLines}` : inlineAfter;
  }
  return restLines;
}

/** Backwards-compatible helper stripping the leading `/model` command prefix while keeping inline & multi-line body. */
export function stripSlashModelLine(text: string): string {
  return stripSlashModelPrefix(text);
}

export interface SlashModelCommand {
  query: string;
  /** Remaining draft text (inline text after `/model <target>` on line 1 AND lines 2+). */
  restText: string;
  matchedAlias?: V2ModelAlias;
  matchedModel?: { harness: V2HarnessId; model_id: string; effort?: V2EffortLevel };
}

function matchCatalogTarget(
  target: string,
  catalog: V2RuntimeCatalog | null | undefined
): Pick<SlashModelCommand, "matchedAlias" | "matchedModel"> | null {
  const clean = target.trim().replace(/^@/, "");
  if (!clean) return null;
  const qLower = clean.toLowerCase();

  const alias = catalog?.aliases.find((a) => a.alias.toLowerCase() === qLower);
  if (alias) {
    return {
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
      matchedModel: {
        harness: model.harness,
        model_id: model.model_id,
        ...(model.default_effort ? { effort: model.default_effort } : {}),
      },
    };
  }
  return null;
}

/**
 * Parses a line-1 `/model [target]` command while strictly preserving trailing inline text
 * (e.g. `/model neon 请保留这段文字` → switches to `neon` and keeps `请保留这段文字`) as well
 * as subsequent lines (`restText`).
 */
export function parseSlashModelCommand(
  text: string,
  catalog: V2RuntimeCatalog | null | undefined
): SlashModelCommand | null {
  if (!text) return null;
  const nl = text.indexOf("\n");
  const firstLineRaw = nl === -1 ? text : text.slice(0, nl);
  const firstLine = firstLineRaw.trim();
  const restLines = nl === -1 ? "" : text.slice(nl + 1);

  const match = /^\/model(?:\s+(.+))?$/i.exec(firstLine);
  if (!match) return null;
  const args = (match[1] ?? "").trim();
  if (!args) return { query: "", restText: restLines };

  // 1. Try full line-1 argument first (handles display names containing spaces, e.g. `GPT Listed`).
  const fullHit = matchCatalogTarget(args, catalog);
  if (fullHit) {
    return {
      query: args.replace(/^@/, ""),
      restText: restLines,
      ...fullHit,
    };
  }

  // 2. Try leading single token + preserve inline trailing body on line 1 (P1 #5).
  const split = /^(\S+)[ \t]+([\s\S]+)$/.exec(args);
  if (split) {
    const token = split[1];
    const inlineTrailing = split[2].trimStart();
    const tokenHit = matchCatalogTarget(token, catalog);
    if (tokenHit) {
      return {
        query: token.replace(/^@/, ""),
        restText: restLines ? `${inlineTrailing}\n${restLines}` : inlineTrailing,
        ...tokenHit,
      };
    }
  }

  return { query: args.replace(/^@/, ""), restText: restLines };
}

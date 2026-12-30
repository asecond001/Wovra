import assert from "node:assert/strict";
import { test } from "node:test";
import {
  applyMention,
  buildMentionCandidates,
  detectMentionTrigger,
  parseSlashModelCommand,
  stripSlashModelLine,
  stripSlashModelPrefix,
} from "../src/renderer/composerMentions";
import { isImeComposing } from "../src/renderer/ime";
import type { V2ModelAlias, V2RuntimeCatalog } from "../src/shared/types";

const ALIASES: V2ModelAlias[] = [
  {
    alias: "neon",
    harness: "antigravity",
    model_id: "gemini-4-neon-high",
    effort: "high",
    description: "Antigravity Neon",
    builtin: true,
    updated_at_ms: 1,
  },
  {
    alias: "astra",
    harness: "codex",
    model_id: "gpt-6.3-astra",
    effort: "high",
    description: "Codex Reviewer",
    builtin: true,
    updated_at_ms: 1,
  },
];

const FILES = ["desktop/src/renderer/App.tsx", "desktop/src/renderer/SessionPanel.tsx", "README.md"];

test("detects @alias and @file mentions and applies completion cleanly", () => {
  const trigger = detectMentionTrigger("请让 @ne", 6);
  assert.deepEqual(trigger, { kind: "mention", start: 3, end: 6, query: "ne" });

  const cands = buildMentionCandidates(trigger!.query, ALIASES, FILES, "mention");
  assert.equal(cands[0]?.kind, "alias");
  assert.equal(cands[0]?.label, "@neon");

  const applied = applyMention("请让 @ne 审查", trigger!, cands[0].insertText);
  assert.equal(applied.text, "请让 @neon  审查");
  assert.equal(applied.cursor, 9);

  const fileTrigger = detectMentionTrigger("看看 @Session", 11);
  assert.equal(fileTrigger?.kind, "mention");
  const fileCands = buildMentionCandidates(fileTrigger!.query, ALIASES, FILES, "mention");
  assert.equal(fileCands[0]?.kind, "file");
  assert.equal(fileCands[0]?.label, "desktop/src/renderer/SessionPanel.tsx");
});

test("parses /model trigger and resolves alias or model_id", () => {
  const slashTrigger = detectMentionTrigger("/model ast", 10);
  assert.deepEqual(slashTrigger, { kind: "slash-model", start: 0, end: 10, query: "ast" });

  const catalog = {
    harnesses: [],
    aliases: ALIASES,
    models: [
      {
        harness: "codex",
        model_id: "gpt-6.3-astra",
        display_name: "GPT-6.3 Astra",
        supports_thinking: true,
        effort_levels: ["medium", "high"],
        default_effort: "high",
        context_window: 200000,
        supports_vision: true,
        supports_steer: true,
        available: true,
        unavailable_reason: null,
        verification: "live",
      },
    ],
  } as unknown as V2RuntimeCatalog;

  const byAlias = parseSlashModelCommand("/model neon", catalog);
  assert.equal(byAlias?.matchedAlias?.alias, "neon");
  assert.equal(byAlias?.matchedModel?.harness, "antigravity");

  const byModel = parseSlashModelCommand("/model gpt-6.3-astra", catalog);
  assert.equal(byModel?.matchedModel?.model_id, "gpt-6.3-astra");
  assert.equal(byModel?.matchedModel?.effort, "high");

  assert.equal(parseSlashModelCommand("普通消息", catalog), null);

  // Line-1 `/model` with trailing unsent draft preserves subsequent lines (P1 #7)
  const multi = parseSlashModelCommand("/model neon\n帮我重构 App.tsx", catalog);
  assert.equal(multi?.matchedAlias?.alias, "neon");
  assert.equal(multi?.restText, "帮我重构 App.tsx");
  assert.equal(stripSlashModelLine("/model neon\n帮我重构 App.tsx"), "帮我重构 App.tsx");

  // P1 #5: Line-1 `/model <alias> <inline body>` preserves inline trailing body text!
  const inline = parseSlashModelCommand("/model astra 请保留这段文字", catalog);
  assert.equal(inline?.matchedAlias?.alias, "astra");
  assert.equal(inline?.restText, "请保留这段文字");

  const inlineAndMulti = parseSlashModelCommand("/model neon 第一行正文\n第二行正文", catalog);
  assert.equal(inlineAndMulti?.matchedAlias?.alias, "neon");
  assert.equal(inlineAndMulti?.restText, "第一行正文\n第二行正文");

  // Accepting a slash-model completion via Tab/Click/Arrow+Enter strips ONLY the command prefix up to trigger.end
  assert.equal(stripSlashModelPrefix("/model ne 请保留这段文字", 9), "请保留这段文字");
  assert.equal(stripSlashModelPrefix("/model ne\n第二行正文", 9), "第二行正文");

  // Once trailing inline body text begins after `/model astra `, mention trigger closes cleanly
  assert.equal(detectMentionTrigger("/model astra 请保留这段文字", 19), null);

  // `/model` on line 2 is NOT treated as a slash command
  assert.equal(parseSlashModelCommand("普通正文\n/model neon", catalog), null);
  assert.equal(detectMentionTrigger("普通正文\n/model ne", 14), null);
});

test("IME composition guard blocks all 3 composition signals consistently (P1 #8)", () => {
  assert.equal(isImeComposing({ nativeEvent: { isComposing: true, keyCode: 13 } as KeyboardEvent }, false), true);
  assert.equal(isImeComposing({ nativeEvent: { isComposing: false, keyCode: 229 } as KeyboardEvent }, false), true);
  assert.equal(isImeComposing({ nativeEvent: { isComposing: false, keyCode: 13 } as KeyboardEvent }, true), true);
  assert.equal(isImeComposing({ nativeEvent: { isComposing: false, keyCode: 13 } as KeyboardEvent }, false), false);
});

test("mention popover keeps keyboard selection isolated from mouse hover (P2 #7)", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const src = fs.readFileSync(
    path.resolve(process.cwd(), "src/renderer/SessionPanel.tsx"),
    "utf8"
  );
  const start = src.indexOf('data-mention-popover="true"');
  const end = src.indexOf("pendingRetryPrompt", start);
  assert.ok(start > 0 && end > start);
  const popoverBlock = src.slice(start, end);
  // Mouse hover must NEVER mutate keyboard `mentionIdx` or `explicitSelection`
  assert.equal(popoverBlock.includes("onMouseEnter"), false);
});

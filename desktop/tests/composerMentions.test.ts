import assert from "node:assert/strict";
import { test } from "node:test";
import {
  applyMention,
  buildMentionCandidates,
  detectMentionTrigger,
  parseSlashModelCommand,
} from "../src/renderer/composerMentions";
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
});

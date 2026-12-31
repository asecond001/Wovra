import assert from "node:assert/strict";
import { test } from "node:test";
import { memoryResults } from "../src/main/contract";
import { memoryProposal } from "../src/main/validate";

const entry = {
  id: "m",
  scope: { kind: "project", project_id: "p" },
  title: "",
  content: "c",
  allowed_models: ["b", "a", "b"],
  source: "worker_proposal",
  confidence: 0.30000001192092896,
  version: 1,
};
const read = (fields: Record<string, unknown>) =>
  memoryResults({ memories: [{ ...entry, ...fields }], memory_revision: 1 }).memories[0].policy;

test("what is read of a memory is written back as it is", () => {
  for (const allowed_models of [["b", "a", "b"], [], [" spaced "]]) {
    const policy = read({ allowed_models })!;
    assert.deepEqual(policy.allowed_models, allowed_models);
    const sent = { scope: { kind: "user" }, title: "", content: "c", policy };
    assert.deepEqual(memoryProposal(sent).policy, policy);
  }
});

test("nothing takes the place of what is missing or cannot be written back", () => {
  for (const fields of [
    { allowed_models: undefined },
    { allowed_models: null },
    { allowed_models: "codex" },
    { allowed_models: ["codex", 1] },
    { allowed_models: Array(65).fill("m") },
    { allowed_models: ["m".repeat(201)] },
    { source: undefined },
    { source: "other" },
    { confidence: undefined },
    { confidence: 2 },
    { source: "web_content" }, // with restrictions
    { source: "repo_file", allowed_models: [], scope: { kind: "user" } },
  ]) {
    assert.equal(read(fields), null, JSON.stringify(fields).slice(0, 80));
  }
  assert.notEqual(read({ source: "web_content", allowed_models: [] }), null);
});

test("a new memory has no policy and needs a title", () => {
  const input = { scope: { kind: "user" }, title: "t", content: "c" };
  assert.equal(memoryProposal(input).policy, null);
  assert.throws(() => memoryProposal({ ...input, title: "" }));
  assert.throws(() => memoryProposal({ ...input, policy: null }));
});

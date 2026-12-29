import assert from "node:assert/strict";
import { test } from "node:test";
import { checkedLoginUrl } from "../src/main/loginPage";

test("only the provider's own https pages are opened, and a refusal repeats nothing", () => {
  const good = "https://auth.openai.com/oauth/authorize?state=abc";
  assert.equal(checkedLoginUrl("codex", good), good);
  for (const bad of [
    "http://auth.openai.com/x?state=SECRET",
    "https://auth.openai.com.evil.test/x?state=SECRET",
    "https://evil@auth.openai.com/x?state=SECRET",
    "https://auth.openai.com:8443/x?state=SECRET",
    "https://claude.ai/x?state=SECRET",
    "file:///etc/passwd?SECRET",
    "javascript:SECRET",
    "SECRET",
    null,
    { toString: () => good },
  ]) {
    assert.throws(
      () => checkedLoginUrl("codex", bad),
      (e: Error) => e.message.startsWith("ERR_LOGIN_PAGE_REFUSED") && !e.message.includes("SECRET"),
      String(bad)
    );
  }
});

import type { V2ProviderId } from "../shared/types";

/** The only pages a sign-in may open. Checked here again, whatever wovrad has checked. */
const HOSTS: Record<V2ProviderId, readonly string[]> = {
  antigravity: ["accounts.google.com", "antigravity.google"],
  codex: ["auth.openai.com", "chatgpt.com"],
  claude: ["claude.ai", "claude.com", "console.anthropic.com", "platform.claude.com"],
};

/** Returns the address to open, or throws. The message never repeats the address. */
export function checkedLoginUrl(provider: V2ProviderId, raw: unknown): string {
  let url: URL | null = null;
  try {
    url = new URL(String(raw));
  } catch {
    // Reported below.
  }
  if (
    typeof raw !== "string" ||
    !url ||
    url.protocol !== "https:" ||
    url.port !== "" ||
    url.username !== "" ||
    url.password !== "" ||
    !HOSTS[provider].includes(url.hostname)
  ) {
    throw new Error("ERR_LOGIN_PAGE_REFUSED: the sign-in page is not one of this provider's");
  }
  return url.toString();
}

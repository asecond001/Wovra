import type { V2Project, V2Session } from "../shared/types";

/** Which conversations a device may see, as it is being chosen. */

export interface AccessDraft {
  all: boolean;
  sessions: string[];
  confirmAll: boolean;
}

export interface ConversationGroup {
  id: string;
  name: string;
  items: { id: string; label: string }[];
}

/** By project, as two projects may well have a conversation of the same name. */
export function groupConversations(
  sessions: Pick<V2Session, "session_id" | "project_id" | "title" | "last_turn_at_ms" | "updated_at_ms">[],
  projects: Pick<V2Project, "project_id" | "name">[],
  allowed: string[]
): ConversationGroup[] {
  const names = new Map(projects.map((p) => [p.project_id, p.name]));
  const known = new Set(sessions.map((s) => s.session_id));
  const order = [...new Set([...names.keys(), ...sessions.map((s) => s.project_id)])];
  const groups = order.map((id) => {
    const own = sessions.filter((s) => s.project_id === id);
    const title = (s: { title: string }) => s.title || "未命名对话";
    return {
      id,
      name: names.get(id) ?? "其他项目",
      items: own.map((s) => ({
        id: s.session_id,
        // The same name twice in one project: the time of the last message tells them apart.
        label: own.some((o) => o !== s && title(o) === title(s))
          ? `${title(s)} · ${new Date(s.last_turn_at_ms ?? s.updated_at_ms).toLocaleString("zh-CN", { dateStyle: "medium", timeStyle: "medium" })}`
          : title(s),
      })),
    };
  });
  const rest = allowed.filter((id) => !known.has(id));
  if (rest.length > 0) {
    groups.push({
      id: "",
      name: "不属于项目",
      items: rest.map((id) => ({ id, label: id === "main" ? "主对话" : id })),
    });
  }
  return groups.filter((g) => g.items.length > 0);
}

/** What was chosen, in words that hold without the list in view. */
export function describeChoice(draft: AccessDraft, groups: ConversationGroup[]): string {
  if (draft.all) return "全部对话，包括以后新建的对话";
  const chosen = groups.flatMap((g) => {
    const items = g.items.filter((i) => draft.sessions.includes(i.id));
    return items.length > 0 ? [{ name: g.id ? g.name : "", items }] : [];
  });
  const count = chosen.reduce((n, g) => n + g.items.length, 0);
  if (count === 0) return "没有选择对话";
  if (count <= 2) {
    return chosen.flatMap((g) => g.items.map((i) => `${g.name}「${i.label}」`)).join("、");
  }
  return `${count} 个对话，${chosen.map((g) => `${g.name || "不属于项目"} ${g.items.length} 个`).join("、")}`;
}

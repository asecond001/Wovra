import type { V2Project, V2Session } from "../shared/types";
import { visibleSessions } from "./runtime";

/** How the lists are read. Sessions by their IDs are only those that are still there. */
export interface WorkspaceSource {
  projects(): Promise<V2Project[]>;
  sessions(ids?: string[]): Promise<V2Session[]>;
}

export interface WorkspaceView {
  projects: V2Project[];
  sessions: V2Session[];
}

interface Patch {
  seq: number;
  ids: string[];
  found: V2Session[];
}

/** Sessions asked for at once; wovrad takes no more. */
const PATCH_IDS = 500;

/**
 * The projects and conversations on screen. All of them are read once and when it is not known
 * what has changed. A change that says which conversations it is about only reads those, so an
 * import does not read everything again for each of its parts. Whatever comes back late never
 * replaces what was read after it.
 */
export class WorkspaceLists {
  private projects: V2Project[] = [];
  private sessions = new Map<string, V2Session>();
  private seq = 0;
  /** The read that `sessions` is of, and what is newer than one still under way. */
  private base = 0;
  private patches: Patch[] = [];
  private changedAt = new Map<string, number>();
  private reading = new Set<number>();
  private projectsAt = 0;
  private wanted = new Set<string>();
  private isPatching = false;

  constructor(
    private readonly source: WorkspaceSource,
    private readonly onView: (view: WorkspaceView) => void,
    private readonly onError: (err: unknown) => void
  ) {}

  view(): WorkspaceView {
    const all = [...this.sessions.values()].sort((a, b) => b.updated_at_ms - a.updated_at_ms);
    return { projects: this.projects, sessions: visibleSessions(this.projects, all) };
  }

  /** Reads everything. Of several at once the one that began last counts. */
  async reload(): Promise<WorkspaceView> {
    const seq = ++this.seq;
    this.reading.add(seq);
    try {
      const [projects, sessions] = await Promise.all([this.source.projects(), this.source.sessions()]);
      if (seq > this.base) {
        this.base = seq;
        this.sessions = new Map(sessions.map((s) => [s.session_id, s]));
        this.changedAt.clear();
        for (const p of this.patches) this.apply(p);
      }
      this.setProjects(seq, projects);
    } finally {
      this.reading.delete(seq);
      const oldest = Math.min(...this.reading);
      this.patches = this.patches.filter((p) => p.seq > oldest);
    }
    const view = this.view();
    this.onView(view);
    return view;
  }

  /** Reads the projects only: there is a new one, whose conversations are told of apart. */
  async reloadProjects(): Promise<void> {
    const seq = ++this.seq;
    try {
      this.setProjects(seq, await this.source.projects());
      this.onView(this.view());
    } catch (err) {
      this.onError(err);
    }
  }

  /** These have changed, are new or are gone. What comes meanwhile is asked for together. */
  async changed(ids: string[]): Promise<void> {
    ids.forEach((id) => this.wanted.add(id));
    if (this.isPatching) return;
    this.isPatching = true;
    try {
      while (this.wanted.size > 0) {
        const part = [...this.wanted].slice(0, PATCH_IDS);
        part.forEach((id) => this.wanted.delete(id));
        const seq = ++this.seq;
        const patch = { seq, ids: part, found: await this.source.sessions(part) };
        if ([...this.reading].some((r) => r < seq)) this.patches.push(patch);
        this.apply(patch);
        this.onView(this.view());
      }
    } catch (err) {
      this.onError(err);
    } finally {
      this.isPatching = false;
    }
  }

  private setProjects(seq: number, projects: V2Project[]): void {
    if (seq < this.projectsAt) return;
    this.projectsAt = seq;
    this.projects = [...projects].sort(
      (a, b) => a.sort_order - b.sort_order || b.updated_at_ms - a.updated_at_ms
    );
  }

  private apply(p: Patch): void {
    if (p.seq < this.base) return;
    const found = new Map(p.found.map((s) => [s.session_id, s]));
    for (const id of p.ids) {
      if (p.seq < (this.changedAt.get(id) ?? 0)) continue;
      this.changedAt.set(id, p.seq);
      const now = found.get(id);
      if (now) this.sessions.set(id, now);
      else this.sessions.delete(id);
    }
  }
}

/** Which conversations an event is about, or null if it does not say. */
export function sessionsOf(payload: Record<string, unknown> | undefined): string[] | null {
  const { session_ids: many, session_id: one } = payload ?? {};
  if (Array.isArray(many) && many.length > 0 && many.every((id) => typeof id === "string")) return many;
  return typeof one === "string" ? [one] : null;
}

export type Openable = "ok" | "gone" | "elsewhere" | "archived" | "project_archived";

/** Whether an imported conversation can be shown, before any other is left for it. */
export function openable(
  session: V2Session | undefined,
  project: V2Project | undefined,
  wanted: { sessionId: string; projectId: string }
): Openable {
  if (!session || session.session_id !== wanted.sessionId || !project) return "gone";
  if (session.project_id !== wanted.projectId || project.project_id !== wanted.projectId) return "elsewhere";
  if (project.archived) return "project_archived";
  return session.archived ? "archived" : "ok";
}

/** Why a conversation was not opened. The one on screen stays. */
export interface OpenProblem {
  reason: Exclude<Openable, "ok"> | "failed";
  message?: string;
}

export interface OpenSteps {
  look(): Promise<Openable>;
  restoreProject(): Promise<unknown>;
  restoreSession(): Promise<unknown>;
  /** Reads the lists again and says whether it is in them. */
  isListed(): Promise<boolean>;
  show(): void;
}

/**
 * Shows an imported conversation. What is on screen is only left for it once it is known to be
 * there, in the project it was imported to, and in the list: else another one would be shown.
 * All of that takes time, in which the user may have gone on: whether it is still wanted is asked
 * after every wait, before anything is changed or shown.
 */
export async function openWhenThere(
  steps: OpenSteps,
  restore: boolean,
  isWanted: () => boolean
): Promise<OpenProblem | "not_wanted" | null> {
  try {
    let state = await steps.look();
    for (const [archived, bringBack] of [
      ["project_archived", steps.restoreProject],
      ["archived", steps.restoreSession],
    ] as const) {
      if (!isWanted()) return "not_wanted";
      if (!restore || state !== archived) continue;
      await bringBack();
      if (!isWanted()) return "not_wanted";
      state = await steps.look();
    }
    if (!isWanted()) return "not_wanted";
    if (state !== "ok") return { reason: state };
    const isListed = await steps.isListed();
    if (!isWanted()) return "not_wanted";
    if (!isListed) return { reason: "failed", message: "它还没有出现在对话列表里，请重试" };
    steps.show();
    return null;
  } catch (err) {
    if (!isWanted()) return "not_wanted";
    return { reason: "failed", message: err instanceof Error ? err.message : String(err) };
  }
}

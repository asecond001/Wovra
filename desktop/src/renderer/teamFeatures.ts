/** One thing a team is to do, as the user reads it. */
export interface FeatureText {
  name: string;
  /** Everything it says, if the name does not. */
  full: string | null;
  /** The name is only the beginning of `full`. */
  isCut: boolean;
}

interface Feature {
  title: string;
  description?: string | null;
}

/** "Do 6 things" is split into numbered features that all carry the goal; returns number and goal. */
function numbered(f: Feature): { n: string; goal: string } | null {
  const n = /^Feature (\d+)$/.exec(f.title)?.[1];
  const prefix = `${f.title} of: `;
  return n && f.description?.startsWith(prefix) ? { n, goal: f.description.slice(prefix.length).trim() } : null;
}

export function featureText(f: Feature): FeatureText {
  const part = numbered(f);
  if (part) return { name: `第 ${part.n} 项`, full: null, isCut: false };
  const title = f.title.trim();
  const full = f.description?.trim() ?? "";
  if (full === "" || full === title) return { name: title, full: null, isCut: false };
  // Titles are cut at a fixed length, the description never is.
  return full.startsWith(title) ? { name: `${title}…`, full, isCut: true } : { name: title, full, isCut: false };
}

/** The goal numbered features share, to be shown once above them. */
export function sharedGoal(features: Feature[]): string | null {
  for (const f of features) {
    const part = numbered(f);
    if (part) return part.goal;
  }
  return null;
}

/** Below a goal that is on screen already, what only repeats it is just numbered. */
export function featureNameUnder(goal: string, f: Feature, index: number): string {
  const text = featureText(f);
  return (text.full ?? text.name) === goal.trim() ? `第 ${index + 1} 项` : text.name;
}

/**
 * Whether a plan was made for this very text. Credentials in the goal come back as "[redacted]",
 * so what stands around them has to be the same.
 */
export function isPlanFor(planGoal: string, text: string): boolean {
  const wanted = text.trim();
  const parts = planGoal.trim().split("[redacted]");
  const first = parts[0]!;
  if (parts.length === 1) return first === wanted;
  const last = parts[parts.length - 1]!;
  if (!wanted.startsWith(first) || !wanted.endsWith(last)) return false;
  let at = first.length;
  const end = wanted.length - last.length;
  for (const part of parts.slice(1, -1)) {
    const found = wanted.indexOf(part, at);
    if (found < 0) return false;
    at = found + part.length;
  }
  return at <= end;
}

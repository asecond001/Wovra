import { useCallback, useEffect, useRef, useState } from "react";
import { errorText } from "./errors";

interface Page<T> {
  items: T[];
  next: string | null;
}

export interface Pages<T> {
  items: T[];
  loading: boolean;
  /** Everything wovrad has was read. */
  done: boolean;
  /** Reads on until at least one item outside `known` arrives, or nothing is left. */
  loadMore: (known: ReadonlySet<string>) => void;
}

/**
 * Items beyond the overview, read page by page. When `key` changes the items are dropped in
 * the same render, replies still under way are ignored, and as many pages as the user had
 * open are read again.
 */
export function usePages<T extends { id: string }>(
  key: string,
  fetchPage: (cursor: string | null) => Promise<Page<T>>,
  onStatus: (text: string, level: "error" | "notice") => void
): Pages<T> {
  const [state, setState] = useState<{ key: string; items: T[]; done: boolean }>({
    key,
    items: [],
    done: false,
  });
  const [loading, setLoading] = useState(false);
  const generation = useRef(0);
  const cursor = useRef<string | null>(null);
  const opened = useRef(0);
  const busy = useRef(false);

  const read = useCallback(
    async (enough: (pages: number, fresh: T[]) => boolean) => {
      if (busy.current) return;
      const gen = generation.current;
      busy.current = true;
      setLoading(true);
      try {
        for (let pages = 1; ; pages++) {
          const from = cursor.current;
          const page = await fetchPage(from);
          if (gen !== generation.current) return;
          const done = page.next === null || page.next === from;
          cursor.current = page.next;
          opened.current++;
          setState((prev) => ({
            key,
            items: prev.key === key ? [...prev.items, ...page.items] : page.items,
            done,
          }));
          if (done || enough(pages, page.items)) return;
        }
      } catch (err) {
        if (gen === generation.current) onStatus(`加载更多失败: ${errorText(err)}`, "error");
      } finally {
        if (gen === generation.current) {
          busy.current = false;
          setLoading(false);
        }
      }
    },
    [key, fetchPage, onStatus]
  );

  useEffect(() => {
    const wanted = opened.current;
    cursor.current = null;
    opened.current = 0;
    setState({ key, items: [], done: false });
    if (wanted > 0) void read((pages) => pages >= wanted);
    return () => {
      generation.current++;
      busy.current = false;
      setLoading(false);
    };
  }, [key, read]);

  const current = state.key === key ? state : { items: [], done: false };
  return {
    items: current.items,
    done: current.done,
    loading,
    loadMore: (known) => void read((_pages, items) => items.some((i) => !known.has(i.id))),
  };
}

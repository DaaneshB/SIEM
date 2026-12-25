import { useLayoutEffect, useState } from "react";
import { useRoute } from "@/lib/route";

export interface Poll<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
}

/**
 * Fetch on mount, then on an interval, with the things a naive version gets
 * wrong: a request in flight is not duplicated by the next tick, and when
 * `deps` change the old answer goes away at once and one still on its way is
 * dropped. Otherwise the numbers for one time range stand under the name of
 * another. A layout effect, so that not even one frame shows them.
 */
export function usePoll<T>(
  fetcher: () => Promise<T>,
  intervalMs = 5000,
  deps: unknown[] = [],
): Poll<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useLayoutEffect(() => {
    let current = true;
    let inFlight = false;
    setData(null);
    setError(null);
    setLoading(true);

    const run = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const result = await fetcher();
        if (!current) return;
        setData(result);
        setError(null);
      } catch (err) {
        if (!current) return;
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        inFlight = false;
        if (current) setLoading(false);
      }
    };

    run();
    const timer = intervalMs ? setInterval(run, intervalMs) : undefined;
    return () => {
      current = false;
      clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, intervalMs]);

  return { data, error, loading };
}

/** `usePoll` for data the time range applies to, which is nearly all of it. */
export function useRangePoll<T>(
  fetcher: (window: number | undefined) => Promise<T>,
  intervalMs = 5000,
  deps: unknown[] = [],
): Poll<T> {
  const { range } = useRoute();
  return usePoll(() => fetcher(range.window), intervalMs, [range.id, ...deps]);
}

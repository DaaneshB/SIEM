import { useEffect, useRef, useState } from "react";

/** Asked each time, so a change in the system's settings counts at once. */
export function movementAllowed(): boolean {
  return !window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

const COUNT_MS = 600;

/** `target`, reached by counting from the number shown before, or from 0. */
export function useCountUp(target: number): number {
  const [shown, setShown] = useState(() => (movementAllowed() ? 0 : target));
  const now = useRef(shown);

  useEffect(() => {
    const from = now.current;
    const set = (n: number) => { now.current = n; setShown(n); };
    if (from === target) return;
    if (!movementAllowed()) { set(target); return; }
    let frame = 0;
    const began = performance.now();
    const step = (at: number) => {
      const part = Math.min(1, Math.max(0, (at - began) / COUNT_MS));
      set(Math.round(from + (target - from) * (1 - (1 - part) ** 3)));
      if (part < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [target]);

  return shown;
}

/** True while a chart may draw itself in: once, not again at each refresh. */
export function useEntrance(): boolean {
  const [on, setOn] = useState(movementAllowed);
  useEffect(() => {
    const timer = setTimeout(() => setOn(false), 1200);
    return () => clearTimeout(timer);
  }, []);
  return on;
}

/** Which of `ids` were not there at the last render of the same list. None
 * are new in a list that has only just appeared, or that `list` says is
 * another one. */
export function useArrivals(ids: string[], list: string): Set<string> {
  const seen = useRef<{ list: string; ids: Set<string> } | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const key = ids.join(" ");
  useEffect(() => {
    if (ids.length === 0) return;
    const before = seen.current;
    seen.current = { list, ids: new Set(ids) };
    setFresh(new Set(before?.list === list ? ids.filter((id) => !before.ids.has(id)) : []));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, list]);
  return fresh;
}

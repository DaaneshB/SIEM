import { useEffect, useRef, useState } from "react";
import { Pause, Play } from "lucide-react";
import { api, EventRow, subscribe } from "@/lib/api";
import { Card, Pill, State } from "@/components/ui";
import { EventDrawer } from "@/components/EventDrawer";
import { useRoute } from "@/lib/route";
import { sensorStyle } from "@/lib/sensors";
import { SEVERITY, severityTone, timeOf, titleOf } from "@/lib/format";

const MAX_ROWS = 300;

/** Newest first, capped, and each event once: the seed and the stream overlap. */
function merge(newer: EventRow[], older: EventRow[]): EventRow[] {
  const known = new Set(newer.map((row) => row.uid));
  return [...newer, ...older.filter((row) => !known.has(row.uid))].slice(0, MAX_ROWS);
}

/**
 * Streaming feed over SSE, seeded with one REST page so the view is not
 * empty until the next packet arrives.
 *
 * Two things a naive feed gets wrong and this does not: the buffer is
 * capped, because a tab left open against a scanner otherwise grows without
 * bound; and pausing stops the list from moving but not the stream, so
 * nothing is lost while the reader is reading -- the counter tells them how
 * much arrived behind the pause.
 */
export function LiveFeed() {
  const { range } = useRoute();
  const [rows, setRows] = useState<EventRow[]>([]);
  const [paused, setPaused] = useState(false);
  const [behind, setBehind] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const buffer = useRef<EventRow[]>([]);
  const pausedRef = useRef(false);

  useEffect(() => { pausedRef.current = paused; }, [paused]);

  useEffect(() => {
    let alive = true;
    setRows([]);
    setError(null);
    setLoading(true);
    buffer.current = [];
    setBehind(0);
    api.events({ limit: 60, window: range.window })
      .then((seed) => { if (alive) { setRows((prev) => merge(prev, seed)); setLoading(false); } })
      .catch((err) => { if (alive) { setError(String(err.message ?? err)); setLoading(false); } });

    const stop = subscribe((row) => {
      if (!alive) return;
      // The stream sends what was just stored, which can be an old log.
      if (range.window && row.time_ms < Date.now() - range.window * 60_000) return;
      if (pausedRef.current) {
        buffer.current = merge([row], buffer.current);
        setBehind(buffer.current.length);
        return;
      }
      setRows((prev) => merge([row], prev));
    });
    return () => { alive = false; stop(); };
  }, [range]);

  const resume = () => {
    setRows((prev) => merge(buffer.current, prev));
    buffer.current = [];
    setBehind(0);
    setPaused(false);
  };

  return (
    <Card
      title="Live event stream"
      action={
        <div className="flex items-center gap-2">
          {paused && behind > 0 && (
            <span className="text-xxs text-warn tabular-nums">{behind} held</span>
          )}
          <button
            onClick={() => (paused ? resume() : setPaused(true))}
            className="pill py-1.5 md:py-0.5 bg-raised text-muted hover:text-ink"
          >
            {paused ? <Play size={11} /> : <Pause size={11} />}
            {paused ? "Resume" : "Pause"}
          </button>
        </div>
      }
    >
      <State loading={loading} error={error} empty={rows.length === 0}>
        <ul className="flex flex-col divide-y divide-line/60 -mx-4 -mb-4">
          {rows.map((row) => (
            <li
              key={row.uid}
              onClick={() => setSelected(row.uid)}
              className="flex flex-wrap md:flex-nowrap items-center gap-x-3 gap-y-1 px-4 py-2.5 hover:bg-raised/60 cursor-pointer"
            >
              <span className="font-mono text-xxs text-faint tabular-nums w-[64px] shrink-0">
                {timeOf(row.time_ms)}
              </span>
              <Pill tone={severityTone(row.severity_id)}>
                {SEVERITY[row.severity_id]?.label ?? "Unknown"}
              </Pill>
              <span className="font-mono text-[12px] break-all grow md:grow-0 md:w-[120px] md:shrink-0 md:truncate"
                    title={row.src_ip ?? undefined}>
                {row.src_ip ?? "--"}
              </span>
              {/* On a phone the row wraps here, to a second line. */}
              <span className="text-[13px] min-w-0 flex-1 basis-[40%] md:basis-0 truncate">
                {row.attack_class ? titleOf(row.attack_class) : row.class_name}
                {row.http_path && (
                  <span className="text-faint font-mono text-xxs ml-2">
                    {row.http_method} {row.http_path}
                  </span>
                )}
              </span>
              {/* Outside the span above, so a long path cannot cut it off. */}
              {row.http_status != null && (
                <span className="font-mono text-xxs text-muted tabular-nums shrink-0"
                      title="HTTP status">
                  {row.http_status}
                </span>
              )}
              <span className={`pill shrink-0 ${sensorStyle(row.source).pill}`}>
                {row.source}
              </span>
            </li>
          ))}
        </ul>
      </State>
      {selected && <EventDrawer uid={selected} onClose={() => setSelected(null)} />}
    </Card>
  );
}

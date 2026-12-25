import { ReactNode, useEffect, useId, useRef, useState } from "react";
import { clsx } from "clsx";
import { Pause, Play, RefreshCw, SlidersHorizontal, X } from "lucide-react";
import { addressIn } from "@/lib/address";
import { api, EventRow, Filters, subscribe } from "@/lib/api";
import { isBlock, markBlocked, matches, merge } from "@/lib/events";
import { PORT_NAMES, SEVERITY, count, timeOf, titleOf, whenOf } from "@/lib/format";
import { setParams, useRoute } from "@/lib/route";
import { sensorLabel } from "@/lib/sensors";
import { usePoll } from "@/lib/usePoll";
import { AlertTable } from "@/components/AlertTable";
import { Card } from "@/components/ui";

const PAGE = 100;
/** The most a live list keeps. A tab left open would grow without end. */
const MAX_LIVE = 300;

/** Every event, to search or to watch. Opens on the serious alerts, standing
 * still. The filters are in the address, so links and bookmarks keep them. */
export function Events() {
  const { params, range } = useRoute();
  const everything = params.get("tab") === "all";
  const live = params.get("live") === "1";
  // 1 is any severity. Left out it is High for alerts, any for everything.
  const usual = everything ? "1" : "4";
  const severity = params.get("min_severity") ?? usual;
  const number = (name: string) => (params.has(name) ? Number(params.get(name)) : undefined);
  const since_ms = number("since_ms"), until_ms = number("until_ms");
  const exact = since_ms !== undefined || until_ms !== undefined;
  const filters: Filters = {
    alerts_only: everything ? undefined : 1,
    min_severity: Number(severity) > 1 ? Number(severity) : undefined,
    source: params.get("source") ?? undefined,
    attack_class: params.get("attack_class") ?? undefined,
    src_ip: params.get("src_ip") ?? undefined,
    dst_port: number("dst_port"),
    blocks_only: params.get("blocks_only") === "1" ? 1 : undefined,
    kinds: params.get("kinds") ?? undefined,
    ...(exact ? { since_ms, until_ms } : { window: range.window }),
  };
  const list = JSON.stringify([filters, live]);
  const phrase = exact ? "in this period" : range.phrase;
  const narrowed = [filters.source, filters.attack_class, filters.src_ip].filter(Boolean).length;
  const emptyText = narrowed || severity !== usual || filters.dst_port !== undefined || filters.blocks_only || filters.kinds
    ? `No event matches these filters ${phrase}`
    : everything ? `No event ${phrase}` : `No high or critical alert ${phrase}`;

  const tab = (id: string) => setParams({ tab: id, min_severity: "", blocks_only: "", kinds: "" });
  // What a click on a chart asked for is about the past.
  const watch = () => setParams({ live: live ? "" : "1", since_ms: "", until_ms: "", kinds: "" });

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <div role="group" aria-label="What to list" className="flex bg-surface rounded-xl p-0.5">
          <Tab on={!everything} onClick={() => tab("")}>Alerts</Tab>
          <Tab on={everything} onClick={() => tab("all")}>Everything</Tab>
        </div>
        <button type="button" role="switch" aria-checked={live} onClick={watch}
                className="ml-auto flex items-center gap-2.5 h-11 px-1 rounded-xl text-[14px]">
          Live
          <span className={clsx("w-11 h-6 rounded-full p-0.5 transition-colors motion-reduce:transition-none", live ? "bg-ok" : "bg-faint")}>
            <span className={clsx("block w-5 h-5 rounded-full bg-white transition-transform motion-reduce:transition-none", live && "translate-x-5")} />
          </span>
        </button>
      </div>
      <FilterBar filters={filters} severity={severity} usual={usual} narrowed={narrowed} />
      {live
        ? <Live key={list} filters={filters} emptyText={emptyText} />
        : <Pages key={list} filters={filters} emptyText={emptyText} />}
    </div>
  );
}

function Tab({ on, onClick, children }: { on: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" aria-pressed={on} onClick={onClick}
            className={clsx("h-10 px-4 rounded-[12px] text-[14px] transition-colors",
                            on ? "bg-rail text-white" : "text-muted hover:text-ink")}>
      {children}
    </button>
  );
}

const KINDS: Record<string, string> = {
  high: "High and critical", other: "Other alerts", scans: "Routine scans",
};

function severityName(id: string): string {
  const { label } = SEVERITY[Number(id)] ?? { label: "Unknown" };
  return id === "1" ? "Any severity" : id === "5" ? label : `${label} and above`;
}

function FilterBar({ filters, severity, usual, narrowed }: {
  filters: Filters; severity: string; usual: string; narrowed: number;
}) {
  // On a phone only. On a wider screen the filters are always there.
  const [open, setOpen] = useState(false);
  const options = usePoll<Record<string, string[]>>(() => api.filters(), 0);
  // One that is set stays in its list, even if the lists could not be loaded.
  const choices = (known: string[] | undefined, set: string | undefined) =>
    [...new Set([...(known ?? []), ...(set ? [set] : [])])];
  const { since_ms, until_ms, dst_port, blocks_only, kinds } = filters;
  // The chip that had the focus is gone once it is removed.
  const all = useRef<HTMLDivElement>(null);
  const remove = (changes: Record<string, string>) => { setParams(changes); all.current?.focus(); };
  const exact = since_ms !== undefined || until_ms !== undefined;

  return (
    <div ref={all} tabIndex={-1} role="group" aria-label="Filters" className="flex flex-col gap-3">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
              className="md:hidden self-start flex items-center gap-2 h-11 px-4 rounded-xl bg-surface text-[14px]">
        <SlidersHorizontal size={16} aria-hidden />
        {severityName(severity)}{narrowed > 0 && `, ${narrowed} more ${narrowed === 1 ? "filter" : "filters"}`}
      </button>
      <div className={clsx("md:grid grid-cols-2 lg:grid-cols-4 gap-3", open ? "grid" : "hidden")}>
        <Select label="Severity" value={severity}
                onChange={(v) => setParams({ min_severity: v === usual ? "" : v })}>
          {["1", "2", "3", "4", "5"].map((id) => <option key={id} value={id}>{severityName(id)}</option>)}
        </Select>
        <Select label="Sensor" value={filters.source ?? ""} onChange={(v) => setParams({ source: v })}>
          <option value="">Any</option>
          {choices(options.data?.sources, filters.source).map((s) => (
            <option key={s} value={s}>{sensorLabel(s)}</option>
          ))}
        </Select>
        <Select label="Attack type" value={filters.attack_class ?? ""} onChange={(v) => setParams({ attack_class: v })}>
          <option value="">Any</option>
          {choices(options.data?.attack_classes, filters.attack_class).map((c) => (
            <option key={c} value={c}>{titleOf(c)}</option>
          ))}
        </Select>
        <AddressFilter value={filters.src_ip ?? ""} />
      </div>
      {(exact || dst_port !== undefined || blocks_only || kinds) && (
        <div className="flex flex-wrap gap-2">
          {exact && (
            <Chip name="period" onRemove={() => remove({ since_ms: "", until_ms: "" })}>
              {since_ms === undefined ? "Until" : whenOf(since_ms, true)}
              {until_ms === undefined ? " to now" : ` to ${whenOf(until_ms, true)}`}
            </Chip>
          )}
          {dst_port !== undefined && (
            <Chip name="port" onRemove={() => remove({ dst_port: "" })}>
              {PORT_NAMES[dst_port] ? `${PORT_NAMES[dst_port]}, port ${dst_port}` : `Port ${dst_port}`}
            </Chip>
          )}
          {kinds && (
            <Chip name="kind of alert" onRemove={() => remove({ kinds: "" })}>
              {kinds.split(",").map((kind) => KINDS[kind] ?? kind).join(", ")}
            </Chip>
          )}
          {blocks_only && (
            <Chip name="blocks" onRemove={() => remove({ blocks_only: "" })}>Only blocks by the IPS</Chip>
          )}
        </div>
      )}
    </div>
  );
}

const FIELD = "h-11 w-full px-3 rounded-xl bg-surface text-ink text-[14px] placeholder:text-muted";

function Select({ label, value, onChange, children }: {
  label: string; value: string; onChange: (value: string) => void; children: ReactNode;
}) {
  return (
    <label className="flex flex-col gap-1 min-w-0">
      <span className="label">{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} className={FIELD}>{children}</select>
    </label>
  );
}

/** Applied on Enter or on leaving it, and only a whole address: a part of one
 * would match nothing, and that reads as if nothing had happened. */
function AddressFilter({ value }: { value: string }) {
  const [text, setText] = useState(value);
  const said = useId();
  const [wrong, setWrong] = useState(false);
  useEffect(() => { setText(value); setWrong(false); }, [value]);
  const apply = () => {
    const typed = text.trim().toLowerCase();
    const address = addressIn(typed);
    setWrong(typed !== "" && address === null);
    if (typed === "" || address) {
      setText(address ?? "");
      if ((address ?? "") !== value) setParams({ src_ip: address ?? "" });
    }
  };
  return (
    <div className="flex flex-col gap-1 min-w-0">
      <label htmlFor={`${said}-field`} className="label">Address</label>
      <input id={`${said}-field`} aria-describedby={wrong ? said : undefined} type="search" value={text} placeholder="Any" autoComplete="off" spellCheck={false}
             aria-invalid={wrong} onChange={(event) => setText(event.target.value)} onBlur={apply}
             onKeyDown={(event) => { if (event.key === "Enter") apply(); }}
             className={clsx(FIELD, "font-mono")} />
      {wrong && <span id={said} role="alert" className="text-xxs text-danger">Not a whole address, so not applied</span>}
    </div>
  );
}

function Chip({ name, onRemove, children }: { name: string; onRemove: () => void; children: ReactNode }) {
  return (
    <span className="inline-flex items-center rounded-xl bg-accent/20 pl-3 text-[13px] tabular-nums">
      {children}
      <button type="button" onClick={onRemove} aria-label={`Remove the filter: ${name}`}
              className="grid place-items-center w-11 h-11 md:w-9 md:h-9 rounded-xl hover:text-link">
        <X size={14} />
      </button>
    </span>
  );
}

const BUTTON = "inline-flex items-center gap-1.5 h-11 md:h-9 px-3 rounded-xl bg-raised text-[13px] text-ink "
  + "hover:text-link aria-disabled:text-muted aria-disabled:opacity-60";

/** The list as it was when it was asked for, a page at a time. */
function Pages({ filters, emptyText }: { filters: Filters; emptyText: string }) {
  const [offset, setOffset] = useState(0);
  const [asked, setAsked] = useState(0);
  const upTo = useRef<string>();
  const { data, error, loading } = usePoll(async () => {
    const page = await api.eventPage(filters, PAGE, offset, upTo.current);
    upTo.current = page.upTo;
    return page;
  }, 0, [offset, asked]);
  const rows = data?.rows ?? [];
  // Once there are pages the buttons stay, or one would lose the focus while
  // its page loads. For the same reason they are never really disabled.
  const paged = useRef(false);
  paged.current ||= rows.length === PAGE;
  const turn = (to: number, possible: boolean) => ({
    "aria-disabled": !possible, onClick: () => { if (possible && !loading) setOffset(to); },
  });
  const title = rows.length ? `${count(offset + 1)} to ${count(offset + rows.length)}, newest first` : "Events";
  const nothing = offset > 0 ? "No more events" : emptyText;

  return (
    <Card title={title} action={
      <div className="flex flex-wrap items-center gap-2">
        <span role="status" className="sr-only">{loading ? "Loading" : error ? "Could not load" : rows.length ? title : nothing}</span>
        {data && <span className="text-xxs text-muted">As of {timeOf(data.at)}</span>}
        <button type="button" className={BUTTON}
                onClick={() => { upTo.current = undefined; setOffset(0); setAsked(asked + 1); }}>
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
        {paged.current && (
          <>
            <button type="button" className={BUTTON} {...turn(offset - PAGE, offset > 0)}>Previous</button>
            <button type="button" className={BUTTON} {...turn(offset + PAGE, loading || rows.length === PAGE)}>Next</button>
          </>
        )}
      </div>
    }>
      <AlertTable key={`${offset} ${asked}`} dense rows={rows} loading={loading} error={error} emptyText={nothing} />
    </Card>
  );
}

/**
 * The newest events, with new ones on top as they are stored.
 *
 * The stream alone would leave holes: it can break off, and in a flood the
 * server skips ahead. So after each of these the newest page is loaded, as
 * long as the whole list. A pause stops the list and nothing else. What comes
 * in is shown a few times a second and not one by one: a flood brings
 * hundreds.
 */
function Live({ filters, emptyText }: { filters: Filters; emptyText: string }) {
  const [rows, setRows] = useState<EventRow[]>([]);
  const [held, setHeld] = useState(0);
  const [paused, setPaused] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [connected, setConnected] = useState(true);
  /** The rows on the page, those to come, and the block lines to look at. */
  const now = useRef({ shown: [] as EventRow[], waiting: [] as EventRow[], blocks: [] as EventRow[], paused: false });

  const update = () => {
    const at = now.current;
    if (at.waiting.length === 0 && at.blocks.length === 0) return;
    at.waiting = merge(at.waiting, [], MAX_LIVE);
    const shown = [...at.shown];
    let changed = false;
    for (const block of at.blocks) {
      if (!markBlocked(at.waiting, block)) changed = markBlocked(shown, block) || changed;
    }
    at.blocks = [];
    // With nothing on the page yet there is nothing to hold still.
    if (!at.paused || shown.length === 0) {
      at.shown = merge(at.waiting, shown, MAX_LIVE);
      at.waiting = [];
      setRows(at.shown);
    } else if (changed) {
      at.shown = shown;
      setRows(shown);
    }
    const known = new Set(at.shown.map((row) => row.uid));
    setHeld(at.waiting.filter((row) => !known.has(row.uid)).length);
  };

  useEffect(() => {
    let current = true;
    let busy = false, again = false;
    let retry: ReturnType<typeof setTimeout>;
    const load = async () => {
      if (busy) { again = true; return; }
      busy = true;
      clearTimeout(retry);
      try {
        const page = await api.events({ ...filters, limit: MAX_LIVE });
        if (!current) return;
        now.current.waiting = merge(now.current.waiting, page, MAX_LIVE);
        update();
        setError(null);
      } catch (err) {
        if (!current) return;
        setError(err instanceof Error ? err.message : String(err));
        retry = setTimeout(load, 10_000);
      } finally {
        busy = false;
        if (current) setLoading(false);
        if (current && again) { again = false; load(); }
      }
    };
    load();
    const stop = subscribe({
      onEvent: (row) => {
        if (isBlock(row)) now.current.blocks.push(row);
        if (matches(row, filters)) now.current.waiting.push(row);
      },
      onMissed: load,
      onOpen: () => setConnected(true),
      onLost: () => setConnected(false),
    });
    const timer = setInterval(update, 400);
    return () => { current = false; stop(); clearInterval(timer); clearTimeout(retry); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);   // Keyed by its filters, so they never change.

  const pause = () => {
    now.current.paused = !paused;
    setPaused(!paused);
    update();
  };

  return (
    <Card title={paused ? "Paused" : "Live"} action={
      <div className="flex flex-wrap items-center gap-2">
        {held > 0 && (
          <span className="text-xxs text-muted tabular-nums">{held === MAX_LIVE ? `${held} or more` : held} waiting</span>
        )}
        <button type="button" onClick={pause} className={BUTTON}>
          {paused ? <Play size={14} aria-hidden /> : <Pause size={14} aria-hidden />}
          {paused ? "Continue" : "Pause"}
        </button>
      </div>
    }>
      {!connected && (
        <p role="status" className="mb-4 text-[13px] text-danger">The live connection is lost. Trying again.</p>
      )}
      {error && rows.length > 0 && (
        <p role="status" className="mb-4 text-[13px] text-danger">
          Could not load the events before these, so some may be missing. Trying again. {error}
        </p>
      )}
      <AlertTable dense rows={rows} loading={loading} error={rows.length ? null : error} emptyText={emptyText} />
      {rows.length === MAX_LIVE && <p className="text-xxs text-muted mt-6">The newest {MAX_LIVE}.</p>}
    </Card>
  );
}

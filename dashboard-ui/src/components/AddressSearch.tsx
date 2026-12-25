import { useEffect, useId, useRef, useState } from "react";
import { clsx } from "clsx";
import { Search } from "lucide-react";
import { api, AddressMatch } from "@/lib/api";
import { count, sinceOf } from "@/lib/format";
import { openView } from "@/lib/route";

const WAIT_MS = 200;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
// Loose: the browser decides whether it really is one.
const IPV6 = /^(?=.*:.*:)[0-9a-f:.]{3,45}$/;

/** The address, if `text` is a whole one, spelled as the sensors spell it. */
function addressIn(text: string): string | null {
  if (IPV4.test(text)) return text;
  if (!IPV6.test(text)) return null;
  try {
    return new URL(`http://[${text}]`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}

/**
 * Finds an address by any part of it. A whole one opens its page on Enter
 * without waiting for the list, and also if no sensor has ever seen it.
 */
export function AddressSearch({ className, onOpen }: { className?: string; onOpen?: () => void }) {
  const [text, setText] = useState("");
  const [found, setFound] = useState<{ query: string; rows: AddressMatch[]; error?: string } | null>(null);
  const [active, setActive] = useState(-1);
  const [open, setOpen] = useState(false);
  /** What Enter was pressed on before its answer had come. */
  const wanted = useRef<string | null>(null);
  const highlighted = useRef<HTMLLIElement>(null);
  const list = useId();
  const query = text.trim().toLowerCase();

  useEffect(() => { highlighted.current?.scrollIntoView({ block: "nearest" }); }, [active]);

  useEffect(() => {
    setActive(-1);
    wanted.current = null;
    if (!query) { setFound(null); return; }
    let current = true;
    const timer = setTimeout(() => {
      api.addresses(query)
        .then((rows) => {
          if (!current) return;
          if (wanted.current === query && rows.length > 0) go(rows[0].src_ip);
          else setFound({ query, rows });
        })
        .catch((err) => { if (current) setFound({ query, rows: [], error: String(err.message ?? err) }); });
    }, WAIT_MS);
    return () => { current = false; clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);

  const close = () => { setOpen(false); setActive(-1); };
  const go = (ip: string) => {
    setText("");
    close();
    openView("attacker", { src_ip: ip });
    onOpen?.();
  };

  // An answer to what was typed before is not one to what stands there now.
  const answer = found?.query === query ? found : null;
  const rows = answer?.rows ?? [];
  const showing = open && answer !== null;

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setOpen(true);
      if (rows.length === 0) return;
      const step = event.key === "ArrowDown" ? 1 : -1;
      setActive((old) => (old < 0 && step < 0 ? rows.length - 1 : (old + step + rows.length) % rows.length));
    } else if (event.key === "Enter") {
      const whole = addressIn(query);
      if (showing && rows[active]) go(rows[active].src_ip);
      else if (whole) go(whole);
      else if (rows.length > 0) go(rows[0].src_ip);
      else if (!answer) wanted.current = query;
    } else if (event.key === "Escape" && query && open) {
      // The first one closes the list, not the menu it may stand in.
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  };

  return (
    <div className={clsx("relative", className)}
         onBlur={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) close(); }}>
      <Search size={17} aria-hidden className="absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
      <input
        type="text"
        role="combobox"
        aria-label="Find an address"
        aria-expanded={showing}
        aria-controls={list}
        aria-autocomplete="list"
        aria-activedescendant={showing && active >= 0 ? `${list}-${active}` : undefined}
        placeholder="Find an address"
        autoComplete="off"
        spellCheck={false}
        value={text}
        onChange={(event) => { setText(event.target.value); setOpen(true); }}
        onFocus={() => setOpen(true)}
        onKeyDown={onKeyDown}
        className="w-full h-11 rounded-xl bg-surface pl-10 pr-3 text-[14px] text-ink placeholder:text-muted"
      />
      {showing && (
        <div className="absolute z-20 mt-2 w-full min-w-[280px] right-0 card border border-line max-h-[50dvh] overflow-y-auto">
          <ul id={list} role="listbox" aria-label="Addresses">
            {rows.map((row, i) => (
              <li key={row.src_ip} ref={i === active ? highlighted : undefined}
                  id={`${list}-${i}`} role="option" aria-selected={i === active}
                  // Not onClick: the input would lose the focus first and
                  // take the list away with it.
                  onMouseDown={(event) => { event.preventDefault(); if (event.button === 0) go(row.src_ip); }}
                  className={clsx("px-4 py-2.5 cursor-pointer hover:bg-raised", i === active && "bg-raised")}>
                <p className="font-mono text-[13px] break-all">{row.src_ip}</p>
                <p className="text-xxs text-muted">
                  {count(row.alerts)} {row.alerts === 1 ? "alert" : "alerts"}, last seen{" "}
                  {sinceOf((Date.now() - row.last_ms) / 1000)}
                </p>
              </li>
            ))}
          </ul>
          {rows.length === 0 && (
            <p role="status" className="px-4 py-3 text-[13px] text-muted">
              {answer.error ? `Could not search: ${answer.error}` : "No sensor has seen such an address"}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

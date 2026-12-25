import { useState } from "react";
import { clsx } from "clsx";
import { api, GeoTotals, Place } from "@/lib/api";
import { count } from "@/lib/format";
import { linkTo, useRoute } from "@/lib/route";
import { noHover } from "@/lib/touch";
import { useRangePoll } from "@/lib/usePoll";
import { BarRow, Card, Outdated, State } from "@/components/ui";
// Made by scripts/make-map.mjs. In the app, so the page asks nobody for it.
import world from "@/assets/world.json";

const POINTS = world.points as Record<string, number[]>;
/** Across, in pixels, on a wide screen. */
const DOT = { least: 11, most: 52, silent: 7 };
/** With more countries than this the dots get smaller, or Europe is one blot. */
const ROOMY = 12;

const toneOf = (place: Place) => (place.high > 0 ? "bg-danger" : place.alerts > 0 ? "bg-accent" : "bg-faint");
/** The addresses there that caused an alert, if there are any. */
const attackersOf = (place: Place) =>
  (place.alerts > 0 ? linkTo("attackers", { country: place.code }) : undefined);

/**
 * Where the attacks come from.
 *
 * One dot in the middle of each country, and no lines between places: the
 * database knows the country of an address and nothing finer. Addresses that
 * have no country, as in the lab, are listed beside the map and not dropped,
 * or the map would show less than there is and not say so.
 */
export function WorldMap() {
  const { range } = useRoute();
  const { data, error, loading } = useRangePoll<GeoTotals>((window) => api.geo({ window }), 30000);
  /** The country the mouse is on, in the map or in the list. */
  const [at, setAt] = useState<string>();
  const countries = data?.countries ?? [];
  const scopes = data?.scopes ?? [];
  const most = Math.max(1, ...countries.map((c) => c.alerts));

  return (
    <State loading={loading && !data} error={data ? null : error}>
      <Outdated error={error} />
      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_320px] gap-5 items-start">
        <Card hero title={`Attacks ${range.window ? range.phrase : "stored"}, by country`} action={<Legend />}>
          <Dots countries={countries} most={most} at={at} onAt={setAt} />
          {!data?.available ? (
            <p className="mt-4 text-[13px] text-muted break-words">
              No geolocation database is loaded, so no country is known ({data?.status}). Point{" "}
              <code>SOC_GEOIP_DB</code> at a GeoLite2 Country database and restart the dashboard.
            </p>
          ) : countries.length === 0 ? (
            <p className="mt-4 text-[13px] text-muted">{scopes.length ? "No address could be placed in a country" : "Nothing was seen"} {range.phrase}.</p>
          ) : (
            <p className="mt-4 text-xxs text-muted">
              Each dot is in the middle of its country: nothing finer is known.
              {countries.some((c) => !POINTS[c.code])
                && ` Not on the map: ${countries.filter((c) => !POINTS[c.code]).map((c) => c.name).join(", ")}.`}
            </p>
          )}
        </Card>

        <div className="flex flex-col gap-5">
          {countries.length > 0 && (
            <Card title={`${count(countries.length)} ${countries.length === 1 ? "country" : "countries"}`}>
              <p className="text-xxs text-muted -mt-2 mb-3">By alerts. Click one for its attackers.</p>
              <ul className="flex flex-col gap-3.5 xl:max-h-[408px] xl:overflow-y-auto xl:-mr-3 xl:pr-3">
                {countries.map((c) => (
                  <li key={c.code} onMouseEnter={() => setAt(c.code)} onMouseLeave={() => setAt(undefined)}>
                    <Ranked place={c} most={most} />
                  </li>
                ))}
              </ul>
            </Card>
          )}
          {scopes.length > 0 && (
            <Card title="Without a country">
              <ul className="flex flex-col gap-2">
                {scopes.map((s) => (
                  <li key={s.code} className="flex items-baseline justify-between gap-3 text-[13px]">
                    <Name place={s} /><Amount place={s} />
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      </div>
    </State>
  );
}

function Ranked({ place, most }: { place: Place; most: number }) {
  return <BarRow label={place.name} href={attackersOf(place)} value={place.alerts} high={place.high}
                 max={most} tone="bg-accent" suffix={<Amount place={place} />} />;
}

function Name({ place }: { place: Place }) {
  // An event with no address belongs to no attacker.
  const href = place.code === "no-address" ? undefined : attackersOf(place);
  return href ? <a href={href} className="hover:underline max-md:py-2">{place.name}</a> : <span>{place.name}</span>;
}

function Amount({ place }: { place: Place }) {
  if (place.alerts === 0) {
    return <span className="font-normal text-muted">{count(place.events)} {place.events === 1 ? "event" : "events"}, no alert</span>;
  }
  return (
    <span className="tabular-nums whitespace-nowrap">
      {place.high > 0 && <span className="text-danger">{count(place.high)} high <span className="text-muted">of </span></span>}
      {count(place.alerts)}
    </span>
  );
}

function Legend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xxs text-muted">
      {[["bg-danger", "High or critical alerts"], ["bg-accent", "Other alerts only"], ["bg-faint", "No alert"]].map(([tone, label]) => (
        <li key={label} className="flex items-center gap-1.5"><span className={clsx("w-2.5 h-2.5 rounded-full", tone)} />{label}</li>
      ))}
    </ul>
  );
}

/** For the eye and the mouse only. The list beside it says and opens the
 * same, in words and by keyboard. */
function Dots({ countries, most, at, onAt }: {
  countries: Place[]; most: number; at?: string; onAt: (code?: string) => void;
}) {
  /** On a touch screen: the one a second tap opens. */
  const [tapped, setTapped] = useState<string>();
  const placed = countries.filter((c) => POINTS[c.code]);
  const named = placed.find((c) => c.code === at);
  const position = ({ code }: Place) => ({
    left: `${(100 * POINTS[code][0]) / world.width}%`, top: `${(100 * POINTS[code][1]) / world.height}%` });
  const largest = DOT.most * Math.max(0.4, Math.min(1, Math.sqrt(ROOMY / placed.length)));
  // The area says how many, so that twice as many do not look like four times.
  const across = ({ alerts }: Place) =>
    (alerts ? DOT.least + (largest - DOT.least) * Math.sqrt(alerts / most) : DOT.silent);
  // Below the middle of the map there is no room under a dot.
  const south = named !== undefined && POINTS[named.code][1] > world.height / 2;

  return (
    <div aria-hidden className="relative" style={{ aspectRatio: `${world.width} / ${world.height}` }}>
      <svg viewBox={`0 0 ${world.width} ${world.height}`} className="absolute inset-0 w-full h-full">
        <path d={world.land} className="fill-line stroke-surface" strokeWidth={0.6} />
      </svg>
      {/* The most alerts first, so a small dot lies on top of a large one. */}
      {placed.map((c) => (
        <a key={c.code} href={attackersOf(c)} tabIndex={-1}
           onMouseEnter={() => onAt(c.code)}
           // A tap is followed by a "leave", and its numbers have to stay.
           onMouseLeave={() => { if (!noHover()) onAt(undefined); }}
           onClick={(event) => {
             if (!noHover() || tapped === c.code) return;
             event.preventDefault();
             setTapped(c.code);
             onAt(c.code);
           }}
           className={clsx("absolute -translate-x-1/2 -translate-y-1/2 rounded-full ring-1 ring-surface transition-opacity",
                           "w-[calc(var(--across)*0.5)] h-[calc(var(--across)*0.5)] md:w-[var(--across)] md:h-[var(--across)]",
                           toneOf(c), !named ? "opacity-80" : named === c ? "opacity-100 z-[1]" : "opacity-40")}
           style={{ ...position(c), "--across": `${across(c)}px` } as React.CSSProperties} />
      ))}
      {named && (
        <p className="absolute z-10 pointer-events-none rounded-xl border border-line bg-surface px-3 py-2 text-xxs shadow-lg whitespace-nowrap"
           // Moved left by as much as it is to the right, so it stays inside.
           style={{ ...position(named), transform: `translate(-${(100 * POINTS[named.code][0]) / world.width}%, ${south ? `calc(-100% - ${across(named) / 2 + 6}px)` : `${across(named) / 2 + 6}px`})` }}>
          <span className="font-semibold">{named.name}</span> <Amount place={named} />
          {named.alerts > 0 && (
            <span className="text-muted"> {named.alerts === 1 ? "alert" : "alerts"}, {count(named.events)} {named.events === 1 ? "event" : "events"}</span>
          )}
        </p>
      )}
    </div>
  );
}

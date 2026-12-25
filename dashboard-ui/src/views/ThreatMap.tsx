import { api, GeoTotals } from "@/lib/api";
import { useRoute } from "@/lib/route";
import { useRangePoll } from "@/lib/usePoll";
import { Card, State, Table } from "@/components/ui";
import { compact } from "@/lib/format";

/**
 * Country-level choropleth.
 *
 * Deliberately not arcs between points. GeoLite2 gives a country, and its
 * coordinates are frequently a national centroid -- drawing a line from a
 * precise origin to a precise target would assert a precision the data does
 * not have. A shaded country is exactly as precise as the input.
 *
 * The scope counts below the map matter as much as the map: every address
 * in the lab range is RFC 5737 documentation space, which has no location at
 * all. Those are reported as what they are rather than being dropped (which
 * would make the map look emptier than the data is) or plotted at 0,0
 * (which is how dashboards end up with a marker in the Gulf of Guinea).
 */
export function ThreatMap() {
  const { params } = useRoute();
  const chosen = params.get("country");
  const { data: geo, error, loading } = useRangePoll<GeoTotals>((window) => api.geo({ window }), 30000);

  const countries = geo?.countries ?? [];
  const scopes = geo?.scopes ?? [];
  const max = Math.max(1, ...countries.map((c) => c.events));

  return (
    <State loading={loading && !geo} error={error}>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="Attack origin" className="lg:col-span-2">
          {!geo?.available ? (
            <div className="flex flex-col items-center justify-center py-12 gap-2 text-center">
              <p className="text-[13px] text-muted">No geolocation database loaded</p>
              <p className="text-xxs text-faint w-full max-w-md break-words">
                {geo?.status}. Point <code>SOC_GEOIP_DB</code> at a GeoLite2 Country
                database and restart the dashboard. Until then nothing is
                plotted — an empty map is honest where invented coordinates
                are not.
              </p>
            </div>
          ) : (
            <State empty={countries.length === 0}>
              <WorldChoropleth countries={countries} max={max} chosen={chosen} />
            </State>
          )}
        </Card>

        <div className="flex flex-col gap-4">
          <Card title="Countries">
            <State empty={countries.length === 0}
                   emptyText={geo?.available ? undefined : "No geolocation database loaded"}>
              <div className="-m-5 p-5 max-h-[480px] overflow-y-auto">
                <Table head={["Country", "Events", "Alerts"]}>
                  {countries.map((c) => (
                    <tr key={c.code} aria-current={c.code === chosen || undefined}
                        className={c.code === chosen ? "bg-raised" : "hover:bg-raised/60"}>
                      <td className="td">
                        <span className="font-mono text-xxs text-faint mr-2">{c.code}</span>
                        {c.name}
                      </td>
                      <td className="td tabular-nums">{compact(c.events)}</td>
                      <td className="td tabular-nums text-danger">{compact(c.alerts)}</td>
                    </tr>
                  ))}
                </Table>
              </div>
            </State>
          </Card>

          <Card title="Unmappable sources">
            <p className="text-xxs text-faint mb-3">
              Addresses with no geographic location. Reported rather than
              dropped, so the map is not quietly narrower than the data.
            </p>
            <State empty={scopes.length === 0}>
              <Table head={["Scope", "Events"]}>
                {scopes.map((s) => (
                  <tr key={s.code} className="hover:bg-raised/60">
                    <td className="td">{s.name}</td>
                    <td className="td tabular-nums">{compact(s.events)}</td>
                  </tr>
                ))}
              </Table>
            </State>
          </Card>
        </div>
      </div>
    </State>
  );
}

/**
 * A tile-grid map: one equal square per country, placed on a coarse
 * geographic grid, shaded by volume.
 *
 * The first attempt here was approximate landmass rectangles on a lat/long
 * grid. It rendered as a scatter of disconnected boxes -- unreadable as a
 * map, and worse, it *implied* geographic accuracy it did not have. A tile
 * grid makes the abstraction explicit: nobody mistakes equal squares for
 * coastline, every country is equally visible regardless of land area, and
 * the ISO code is right there to read.
 *
 * Built in plain SVG rather than from a topology library because the UI must
 * render with no network at all, and 300 KB of world borders is a poor
 * trade for a view whose only claim is "most of this came from here".
 */
function WorldChoropleth({ countries, max, chosen }: {
  countries: GeoTotals["countries"]; max: number; chosen: string | null;
}) {
  const byCode = new Map(countries.map((c) => [c.code, c]));
  const cols = Math.max(...TILES.map((t) => t.c)) + 1;
  const rows = Math.max(...TILES.map((t) => t.r)) + 1;
  const untiled = countries.filter((c) => !TILES.some((t) => t.code === c.code));
  const SIZE = 26;
  const GAP = 3;

  return (
    <div className="w-full">
      <svg
        viewBox={`0 0 ${cols * (SIZE + GAP)} ${rows * (SIZE + GAP)}`}
        className="w-full h-auto"
        role="img"
        aria-label="Attack volume by country, shown as a tile grid"
      >
        {TILES.map((tile) => {
          const hit = byCode.get(tile.code);
          // Square root, not linear: one very loud source otherwise flattens
          // every other country to invisible.
          const weight = hit ? Math.max(0.18, Math.sqrt(hit.events / max)) : 0;
          const x = tile.c * (SIZE + GAP);
          const y = tile.r * (SIZE + GAP);
          return (
            <g key={tile.code}>
              <title>
                {hit
                  ? `${tile.name}: ${hit.events} events, ${hit.alerts} alerts`
                  : `${tile.name}: none observed`}
              </title>
              <rect
                x={x} y={y} width={SIZE} height={SIZE} rx={4}
                fill={hit ? "rgb(var(--danger))" : "rgb(var(--line))"}
                fillOpacity={hit ? weight : 0.35}
                stroke={tile.code === chosen ? "rgb(var(--ink))" : "none"} strokeWidth={2}
              />
              <text
                x={x + SIZE / 2} y={y + SIZE / 2 + 3.5}
                textAnchor="middle" fontSize="10" fontWeight={hit ? 600 : 400}
                fill={!hit ? "rgb(var(--faint))" : weight > 0.7 ? "rgb(var(--bg))" : "rgb(var(--ink))"}
              >
                {tile.code}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="flex items-center gap-2 mt-3">
        <span className="label">Fewer</span>
        <div
          className="flex-1 h-1.5 rounded-full"
          style={{ background: "linear-gradient(90deg, rgb(var(--line)), rgb(var(--danger)))" }}
        />
        <span className="label">More</span>
      </div>
      <p className="text-xxs text-faint mt-2">
        Equal-area tiles on a coarse geographic grid, not a projection.
        Country-level resolution is all GeoLite2 gives, so nothing finer is drawn.
      </p>
      {untiled.length > 0 && (
        <p className="text-xxs text-faint mt-1">
          Not on the grid: {untiled.map((c) => `${c.name} (${compact(c.events)})`).join(", ")}.
        </p>
      )}
    </div>
  );
}

/**
 * Column/row placement for the tile grid. Roughly geographic -- Americas
 * left, Europe and Africa centre, Asia and Oceania right -- which is as
 * much geography as equal squares can carry.
 */
const TILES: { code: string; name: string; c: number; r: number }[] = [
  // Row 0 -- far north
  { code: "CA", name: "Canada", c: 2, r: 0 },
  { code: "IS", name: "Iceland", c: 5, r: 0 },
  { code: "NO", name: "Norway", c: 7, r: 0 },
  { code: "SE", name: "Sweden", c: 8, r: 0 },
  { code: "FI", name: "Finland", c: 9, r: 0 },
  { code: "RU", name: "Russia", c: 11, r: 0 },
  // Row 1
  { code: "US", name: "United States", c: 2, r: 1 },
  { code: "IE", name: "Ireland", c: 5, r: 1 },
  { code: "GB", name: "United Kingdom", c: 6, r: 1 },
  { code: "DK", name: "Denmark", c: 7, r: 1 },
  { code: "PL", name: "Poland", c: 8, r: 1 },
  { code: "UA", name: "Ukraine", c: 9, r: 1 },
  { code: "KZ", name: "Kazakhstan", c: 10, r: 1 },
  { code: "CN", name: "China", c: 11, r: 1 },
  { code: "JP", name: "Japan", c: 13, r: 1 },
  // Row 2
  { code: "MX", name: "Mexico", c: 2, r: 2 },
  { code: "PT", name: "Portugal", c: 5, r: 2 },
  { code: "FR", name: "France", c: 6, r: 2 },
  { code: "NL", name: "Netherlands", c: 7, r: 2 },
  { code: "DE", name: "Germany", c: 8, r: 2 },
  { code: "RO", name: "Romania", c: 9, r: 2 },
  { code: "IR", name: "Iran", c: 10, r: 2 },
  { code: "IN", name: "India", c: 11, r: 2 },
  { code: "KR", name: "South Korea", c: 12, r: 2 },
  { code: "TW", name: "Taiwan", c: 13, r: 2 },
  // Row 3
  { code: "CO", name: "Colombia", c: 3, r: 3 },
  { code: "ES", name: "Spain", c: 5, r: 3 },
  { code: "IT", name: "Italy", c: 6, r: 3 },
  { code: "CH", name: "Switzerland", c: 7, r: 3 },
  { code: "TR", name: "Türkiye", c: 8, r: 3 },
  { code: "IQ", name: "Iraq", c: 9, r: 3 },
  { code: "PK", name: "Pakistan", c: 10, r: 3 },
  { code: "BD", name: "Bangladesh", c: 11, r: 3 },
  { code: "VN", name: "Vietnam", c: 12, r: 3 },
  { code: "PH", name: "Philippines", c: 13, r: 3 },
  // Row 4
  { code: "BR", name: "Brazil", c: 3, r: 4 },
  { code: "MA", name: "Morocco", c: 5, r: 4 },
  { code: "DZ", name: "Algeria", c: 6, r: 4 },
  { code: "EG", name: "Egypt", c: 7, r: 4 },
  { code: "SA", name: "Saudi Arabia", c: 8, r: 4 },
  { code: "AE", name: "United Arab Emirates", c: 9, r: 4 },
  { code: "TH", name: "Thailand", c: 11, r: 4 },
  { code: "MY", name: "Malaysia", c: 12, r: 4 },
  { code: "HK", name: "Hong Kong", c: 13, r: 4 },
  // Row 5
  { code: "PE", name: "Peru", c: 2, r: 5 },
  { code: "NG", name: "Nigeria", c: 6, r: 5 },
  { code: "ET", name: "Ethiopia", c: 8, r: 5 },
  { code: "KE", name: "Kenya", c: 9, r: 5 },
  { code: "ID", name: "Indonesia", c: 12, r: 5 },
  { code: "SG", name: "Singapore", c: 11, r: 5 },
  // Row 6
  { code: "AR", name: "Argentina", c: 3, r: 6 },
  { code: "CL", name: "Chile", c: 2, r: 6 },
  { code: "ZA", name: "South Africa", c: 7, r: 6 },
  { code: "AU", name: "Australia", c: 12, r: 6 },
  { code: "NZ", name: "New Zealand", c: 13, r: 6 },
];

/**
 * Makes src/assets/world.json, the map on the Map page: the outline of every
 * country, and one point for each. Run it only to change the map. A build
 * does not need it, so what it uses is not among our dependencies:
 *
 *   npm install --no-save d3-geo@3.1.1 topojson-client@3.1.0 \
 *     world-atlas@2.0.2 i18n-iso-countries@7.14.0
 *   node scripts/make-map.mjs
 *
 * The borders are Natural Earth's, which are in the public domain.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { geoArea, geoCentroid, geoContains, geoBounds, geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";

const require = createRequire(import.meta.url);
const { numericToAlpha2 } = require("i18n-iso-countries");
const atlas = (scale) => {
  const world = JSON.parse(readFileSync(require.resolve(`world-atlas/countries-${scale}.json`), "utf8"));
  return feature(world, world.objects.countries).features;
};

/** The coarse outlines are enough to look at, and a sixth of the size. */
const shapes = atlas("110m").filter((f) => f.properties.name !== "Antarctica");
const WIDTH = 1000;
const projection = geoNaturalEarth1().fitWidth(WIDTH, { type: "FeatureCollection", features: shapes });
const path = geoPath(projection).digits(1);
const [, [, bottom]] = path.bounds({ type: "FeatureCollection", features: shapes });

/** Its largest part, or Alaska would pull the point of the US to Canada. */
function mainland({ geometry }) {
  if (geometry.type === "Polygon") return geometry;
  return geometry.coordinates.map((coordinates) => ({ type: "Polygon", coordinates }))
    .reduce((a, b) => (geoArea(b) > geoArea(a) ? b : a));
}

/** The middle, or the nearest place to it that is inside. */
function middle(shape) {
  const centre = geoCentroid(shape);
  if (geoContains(shape, centre)) return centre;
  const [[west, south], [east, north]] = geoBounds(shape);
  const away = ([x, y]) => (x - centre[0]) ** 2 + (y - centre[1]) ** 2;
  let best = null;
  for (let i = 1; i < 60; i += 1) {
    for (let j = 1; j < 60; j += 1) {
      const at = [west + ((east - west) * i) / 60, south + ((north - south) * j) / 60];
      if (geoContains(shape, at) && (!best || away(at) < away(best))) best = at;
    }
  }
  return best ?? centre;
}

/** Natural Earth counts these as part of another country, or gives no code. */
const MISSING = {
  BQ: [-68.3, 12.2], BV: [3.4, -54.4], CC: [96.9, -12.2], CX: [105.7, -10.5], GF: [-53.1, 3.9],
  GI: [-5.35, 36.1], GP: [-61.5, 16.2], MQ: [-61, 14.6], RE: [55.5, -21.1], SJ: [16, 78.6],
  TK: [-171.8, -9.2], TV: [179.2, -8.5], UM: [166.6, 19.3], YT: [45.2, -12.8],
};

const points = { ...MISSING };
// The largest last: a reef in the Timor Sea has Australia's number too.
for (const country of atlas("50m").sort((a, b) => geoArea(a) - geoArea(b))) {
  const code = country.properties.name === "Kosovo" ? "XK" : numericToAlpha2(country.id);
  if (code && code !== "AQ") points[code] = middle(mainland(country));
}
const round = (n) => Math.round(n * 10) / 10;
writeFileSync(new URL("../src/assets/world.json", import.meta.url), `${JSON.stringify({
  width: WIDTH, height: Math.ceil(bottom),
  points: Object.fromEntries(Object.entries(points).sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([code, at]) => [code, projection(at).map(round)])),
  land: shapes.map((shape) => path(shape)).join(""),
})}\n`);

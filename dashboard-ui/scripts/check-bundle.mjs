/**
 * Refuse to ship a bundle containing preview sample data.
 *
 * `src/mock.ts` fabricates events, a fake EventSource and fake statistics so
 * the UI can be reviewed with no collector behind it. It is gated on a
 * build-time flag, so a normal build drops it -- but "should be dropped" is
 * a claim worth checking rather than trusting.
 *
 * The stakes are why this is a build step and not a comment: a dashboard
 * quietly streaming invented alerts is indistinguishable from a real
 * incident until someone reads the source, and the reasonable reaction to
 * invented alerts is alarm. This already caused one such scare, from the
 * preview files rather than the bundle. One guard covers both paths.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2];
const MARKERS = [
  "installMocks",
  "MockEventSource",
  "GeoLite2-Country (sample)",
  "198.51.100",
  "203.0.113",
  "192.0.2.",
];

const files = [];
(function walk(d) {
  for (const entry of readdirSync(d, { withFileTypes: true })) {
    const full = join(d, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (/\.(js|css|html)$/.test(entry.name)) files.push(full);
  }
})(dir);

const found = [];
for (const file of files) {
  const text = readFileSync(file, "utf8");
  for (const marker of MARKERS) {
    if (text.includes(marker)) found.push(`${file}: ${marker}`);
  }
}

if (found.length) {
  console.error("REFUSING: preview sample data found in the production bundle");
  for (const line of found) console.error("  " + line);
  process.exit(1);
}
console.log(`bundle clean: ${files.length} files, no sample-data markers`);

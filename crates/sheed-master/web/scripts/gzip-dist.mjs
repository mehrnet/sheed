import { readFileSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

// The panel embeds these precompressed files and serves them when the client
// advertises gzip, which keeps the static bundle small over slow links.
for (const name of ["app.js", "style.css"]) {
  const data = readFileSync(new URL(`../dist/${name}`, import.meta.url));
  writeFileSync(
    new URL(`../dist/${name}.gz`, import.meta.url),
    gzipSync(data, { level: 9 }),
  );
}

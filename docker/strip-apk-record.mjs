import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

// Container Analysis scores whatever /lib/apk/db/installed still names.
// The runtime image has no apk binary, so deleting npm's files does not
// clear npm-12 or node-gyp. Rewrite the database to match the files.
const drop = new Set(["npm-12", "node-gyp"]);

/**
 * @param {string} text Contents of an apk installed database.
 * @returns {string} The same database without the dropped packages.
 */
export function stripApkRecord(text) {
  const kept = text.split("\n\n").filter((block) => {
    const name = block.match(/^P:(.*)$/m);
    return !name || !drop.has(name[1]);
  });
  const out = `${kept.filter(Boolean).join("\n\n").replace(/\n+$/, "")}\n`;
  if (!/^P:nodejs-24$/m.test(out)) {
    throw new Error("apk database rewrite dropped nodejs-24");
  }
  for (const name of drop) {
    if (new RegExp(`^P:${name}$`, "m").test(out)) {
      throw new Error(`apk database still records ${name}`);
    }
  }
  return out;
}

function main() {
  const installed = process.argv[2] || "/lib/apk/db/installed";
  fs.writeFileSync(
    installed,
    stripApkRecord(fs.readFileSync(installed, "utf8"))
  );
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  main();
}

// Copy the shared UI into web/ (the PWA build) and add PWA head tags.
// ui/ is the single source of truth; tests assert web/ copies are identical.
import {copyFileSync, readFileSync, writeFileSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
for (const file of ["app.js", "vault.js", "styles.css"]) {
  copyFileSync(join(root, "ui", file), join(root, "web", file));
}
const pwaHead = [
  '<link rel="manifest" href="manifest.webmanifest">',
  '<meta name="theme-color" content="#042f2e">',
  '<link rel="icon" href="icon-192.png" type="image/png">',
  '<link rel="apple-touch-icon" href="apple-touch-icon.png">',
  '<meta name="description" content="FileVault — local file vault. Password-encrypt files, no account, no cloud. Bilingual EN/FA.">',
].join("\n");
const html = readFileSync(join(root, "ui", "index.html"), "utf8")
  .replace('<link rel="stylesheet" href="styles.css">',
    '<link rel="stylesheet" href="styles.css">\n' + pwaHead);
writeFileSync(join(root, "web", "index.html"), html);
console.log("web/ synced from ui/");

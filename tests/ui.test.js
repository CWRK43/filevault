"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const root = path.join(__dirname, "..");
const app = require("../ui/app.js");
const read = (...p) => fs.readFileSync(path.join(root, ...p), "utf8");

test("i18n parity: EN and FA have identical keys, none empty", () => {
  const en = Object.keys(app.STRINGS.en).sort();
  const fa = Object.keys(app.STRINGS.fa).sort();
  assert.deepStrictEqual(fa, en);
  for (const lang of ["en", "fa"])
    for (const [k, v] of Object.entries(app.STRINGS[lang]))
      assert.ok(typeof v === "string" && v.trim().length > 0, `${lang}.${k} empty`);
});

test("every data-i18n key in index.html exists in both languages", () => {
  const html = read("ui", "index.html");
  const keys = [...html.matchAll(/data-i18n(?:-ph)?="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(keys.length >= 15);
  for (const k of keys) {
    assert.ok(app.STRINGS.en[k], `en missing ${k}`);
    assert.ok(app.STRINGS.fa[k], `fa missing ${k}`);
  }
});

test("every core error code has EN+FA text", () => {
  const codes = ["empty_password", "password_too_short", "password_too_long",
    "invalid_format", "unsupported_version", "unsupported_profile",
    "unsupported_profile_desktop", "wrong_password_or_tampered", "truncated",
    "already_exists", "same_file", "not_a_file", "invalid_path",
    "no_webcrypto", "io", "unknown"];
  for (const c of codes) {
    assert.ok(app.STRINGS.en["err_" + c], `en missing err_${c}`);
    assert.ok(app.STRINGS.fa["err_" + c], `fa missing err_${c}`);
  }
  // And the Rust core really emits the codes the UI translates.
  const lib = read("crates", "vault", "src", "lib.rs");
  for (const c of codes.filter((c) => !["unsupported_profile_desktop", "no_webcrypto", "invalid_path", "unknown"].includes(c)))
    assert.ok(lib.includes(`"${c}"`), `core does not emit ${c}`);
});

test("lost-password warning is explicit in both languages", () => {
  assert.match(app.STRINGS.en.warningLost, /lose the password.*gone forever/i);
  assert.match(app.STRINGS.fa.warningLost, /گم کنید.*از دست می‌رود/);
});

test("RTL: fa sets dir=rtl and lang, only the language is persisted", () => {
  const js = read("ui", "app.js");
  assert.match(js, /documentElement\.dir = lang === "fa" \? "rtl" : "ltr"/);
  assert.match(js, /documentElement\.lang = lang/);
  const writes = [...js.matchAll(/localStorage\.setItem\((\w+)/g)].map((m) => m[1]);
  assert.deepStrictEqual(writes, ["LANG_KEY"],
    "only the language choice may be stored — never the password");
  assert.ok(!/sessionStorage|indexedDB|document\.cookie/.test(js));
  assert.ok(!/sessionStorage|indexedDB|document\.cookie/.test(read("ui", "vault.js")));
});

test("XSS/network: textContent only, no innerHTML/eval/XHR in UI", () => {
  for (const file of [["ui", "app.js"], ["ui", "vault.js"],
                      ["web", "app.js"], ["web", "vault.js"]]) {
    const src = read(...file);
    assert.ok(!/\.innerHTML\s*[=+)]/.test(src), `${file} uses innerHTML`);
    assert.ok(!src.includes("insertAdjacentHTML"), `${file} insertAdjacentHTML`);
    assert.ok(!src.includes("document.write"), `${file} document.write`);
    assert.ok(!/\beval\s*\(/.test(src), `${file} eval`);
    assert.ok(!src.includes("XMLHttpRequest"), `${file} XHR`);
    assert.ok(!src.includes("fetch("), `${file} fetch`);
  }
  const sw = read("web", "sw.js");
  assert.match(sw, /url\.origin !== self\.location\.origin/);
});

test("password fields are cleared after success and never logged", () => {
  const js = read("ui", "app.js");
  assert.match(js, /clearPasswords\(\)/);
  assert.ok(!/console\.(log|info|warn|error)/.test(js), "no console logging in UI");
  assert.ok(!/console\.(log|info|warn|error)/.test(read("ui", "vault.js")));
  const lib = read("src-tauri", "src", "lib.rs");
  assert.match(lib, /Zeroizing::new\(password\)/);
  assert.ok(!/println!|eprintln!|dbg!/.test(lib), "no password-adjacent logging");
});

test("web build mirrors ui and is installable offline", () => {
  for (const f of ["app.js", "vault.js", "styles.css"])
    assert.strictEqual(read("web", f), read("ui", f), `web/${f} drifted from ui/`);
  const webHtml = read("web", "index.html");
  assert.match(webHtml, /rel="manifest"/);
  const stripped = webHtml.split("\n")
    .filter((l) => !/manifest|theme-color|apple-touch-icon|rel="icon"|name="description"/.test(l))
    .join("\n");
  assert.strictEqual(stripped, read("ui", "index.html"));
  const manifest = JSON.parse(read("web", "manifest.webmanifest"));
  assert.strictEqual(manifest.display, "standalone");
  assert.ok(manifest.icons.some((i) => i.sizes === "512x512"));
  for (const icon of manifest.icons)
    assert.ok(fs.existsSync(path.join(root, "web", icon.src)), icon.src);
  const sw = read("web", "sw.js");
  for (const asset of ["index.html", "app.js", "vault.js", "styles.css"])
    assert.ok(sw.includes(asset), `sw missing ${asset}`);
});

test("tauri config: strict CSP, minimal capabilities, own commands only", () => {
  const conf = JSON.parse(read("src-tauri", "tauri.conf.json"));
  assert.strictEqual(conf.identifier, "io.github.cwrk43.filevault");
  assert.match(conf.app.security.csp, /default-src 'self'/);
  assert.match(conf.app.security.csp, /object-src 'none'/);
  assert.ok(!conf.app.security.csp.includes("https:"), "CSP allows remote");
  const caps = JSON.parse(read("src-tauri", "capabilities", "default.json"));
  assert.deepStrictEqual(caps.permissions.sort(), [
    "core:event:allow-listen", "core:event:allow-unlisten",
    "dialog:allow-confirm", "dialog:allow-open", "dialog:allow-save",
  ]);
  const lib = read("src-tauri", "src", "lib.rs");
  assert.strictEqual((lib.match(/#\[tauri::command\]/g) || []).length, 4);
  for (const cmd of ["file_info", "path_exists", "encrypt", "decrypt"])
    assert.match(lib, new RegExp(`fn ${cmd}\\(`));
  for (const icon of conf.bundle.icon)
    assert.ok(fs.existsSync(path.join(root, "src-tauri", icon)), icon);
});

test("overwrite needs explicit confirmation in the UI flow", () => {
  const js = read("ui", "app.js");
  assert.match(js, /path_exists/);
  assert.match(js, /dialog\.confirm\(t\(\)\.confirmOverwrite\)/);
  assert.match(js, /let overwrite = false/);
});

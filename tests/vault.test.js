"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const FV = require("../ui/vault.js");

const PW = "correct horse battery staple";
const FAST = { iterations: 100000 };
const pattern = (n) => Uint8Array.from({ length: n }, (_, i) => (i * 31 + 7) % 251);

test("roundtrip: empty, small, chunk-boundary and multi-chunk", async () => {
  for (const size of [0, 1, 100, FV.CHUNK_SIZE, FV.CHUNK_SIZE + 1, 200000]) {
    const data = pattern(size);
    const vault = await FV.encryptBytes(data, PW, "photo.jpg", FAST);
    assert.strictEqual(String.fromCharCode(...vault.slice(0, 4)), "FVLT");
    assert.strictEqual(vault[4], 1, "version");
    assert.strictEqual(vault[5], 2, "compatible profile");
    const back = await FV.decryptBytes(vault, PW);
    assert.deepStrictEqual(back.data, data, `size ${size}`);
    assert.strictEqual(back.name, "photo.jpg");
    assert.strictEqual(back.size, size);
  }
});

test("roundtrip preserves unicode file name", async () => {
  const vault = await FV.encryptBytes(pattern(10), PW, "عکس خانواده.jpg", FAST);
  assert.strictEqual((await FV.decryptBytes(vault, PW)).name, "عکس خانواده.jpg");
});

test("default iterations are 600,000 (OWASP) in the header", async () => {
  const vault = await FV.encryptBytes(pattern(3), PW, "a.txt");
  const v = new DataView(vault.buffer, vault.byteOffset);
  assert.strictEqual(v.getUint32(40, true), 600000);
  assert.strictEqual(FV.parseHeader(vault).iterations, 600000);
});

test("same input encrypts differently each time (random salt/nonce)", async () => {
  const a = await FV.encryptBytes(pattern(50), PW, "a.txt", FAST);
  const b = await FV.encryptBytes(pattern(50), PW, "a.txt", FAST);
  assert.notDeepStrictEqual(a, b);
});

test("wrong password is rejected", async () => {
  const vault = await FV.encryptBytes(pattern(50), PW, "a.txt", FAST);
  await assert.rejects(FV.decryptBytes(vault, "wrong password entirely"),
    (e) => e.code === "wrong_password_or_tampered");
});

test("tampering is detected: header, metadata, ciphertext, tag", async () => {
  const vault = await FV.encryptBytes(pattern(150000), PW, "a.bin", FAST);
  for (const offset of [8, 24, 40, FV.HEADER_LEN + 6, vault.length - 1,
                        Math.floor(vault.length / 2)]) {
    const bad = Uint8Array.from(vault);
    bad[offset] ^= 1;
    await assert.rejects(FV.decryptBytes(bad, PW),
      (e) => e.code === "wrong_password_or_tampered", `offset ${offset}`);
  }
});

test("truncation, appended garbage and reordering are detected", async () => {
  const vault = await FV.encryptBytes(pattern(200000), PW, "a.bin", FAST);
  await assert.rejects(FV.decryptBytes(vault.slice(0, vault.length - 1), PW));
  await assert.rejects(FV.decryptBytes(vault.slice(0, 10), PW),
    (e) => e.code === "invalid_format");
  await assert.rejects(FV.decryptBytes(new Uint8Array(0), PW),
    (e) => e.code === "invalid_format");
  const appended = new Uint8Array(vault.length + 1);
  appended.set(vault);
  await assert.rejects(FV.decryptBytes(appended, PW));

  // Swap the first two data records.
  const starts = [];
  let offset = FV.HEADER_LEN;
  const view = new DataView(vault.buffer, vault.byteOffset);
  while (offset < vault.length) {
    starts.push(offset);
    offset += 4 + view.getUint32(offset, true);
  }
  const [r1, r2, r3] = [starts[1], starts[2], starts[3]];
  const bad = new Uint8Array(vault.length);
  bad.set(vault.slice(0, r1), 0);
  bad.set(vault.slice(r2, r3), r1);
  bad.set(vault.slice(r1, r2), r1 + (r3 - r2));
  bad.set(vault.slice(r3), r3);
  await assert.rejects(FV.decryptBytes(bad, PW),
    (e) => e.code === "wrong_password_or_tampered");
});

test("strong-profile (desktop) files get a clear rejection in the browser", async () => {
  const vault = await FV.encryptBytes(pattern(10), PW, "a.txt", FAST);
  const strong = Uint8Array.from(vault);
  strong[5] = 1; // pretend Argon2id profile
  await assert.rejects(FV.decryptBytes(strong, PW),
    (e) => e.code === "unsupported_profile_desktop");
  const future = Uint8Array.from(vault);
  future[4] = 99;
  await assert.rejects(FV.decryptBytes(future, PW),
    (e) => e.code === "unsupported_version");
  const notVault = Uint8Array.from(vault);
  notVault[0] = 0x58;
  await assert.rejects(FV.decryptBytes(notVault, PW),
    (e) => e.code === "invalid_format");
  const hugeKdf = Uint8Array.from(vault);
  new DataView(hugeKdf.buffer).setUint32(40, 0xffffffff, true);
  await assert.rejects(FV.decryptBytes(hugeKdf, PW),
    (e) => e.code === "invalid_format");
});

test("password rules", async () => {
  await assert.rejects(FV.encryptBytes(pattern(1), "short", "a.txt", FAST),
    (e) => e.code === "password_too_short");
  await assert.rejects(FV.encryptBytes(pattern(1), "", "a.txt", FAST),
    (e) => e.code === "empty_password");
  const vault = await FV.encryptBytes(pattern(1), PW, "a.txt", FAST);
  await assert.rejects(FV.decryptBytes(vault, ""),
    (e) => e.code === "empty_password");
});

test("blob roundtrip (the web download path)", async () => {
  const data = pattern(150000);
  const blob = await FV.encryptBlob(new Blob([data]), PW, "a.bin", FAST);
  const back = await FV.decryptBlob(blob, PW);
  assert.strictEqual(back.name, "a.bin");
  assert.deepStrictEqual(new Uint8Array(await back.blob.arrayBuffer()), data);
});

/* Cross-implementation proof: this fixture was encrypted by the Rust
 * core in compatible mode with password "correct horse battery
 * staple"; WebCrypto must open it. Plaintext: 70,000 bytes,
 * byte i = (i*31+7) % 251, name fixture.bin. */
test("decrypts the Rust-encrypted fixture", async () => {
  const b64 = fs.readFileSync(
    path.join(__dirname, "fixtures", "rust-encrypted.b64"), "utf8");
  const vault = new Uint8Array(Buffer.from(b64, "base64"));
  const back = await FV.decryptBytes(vault, PW);
  assert.strictEqual(back.name, "fixture.bin");
  assert.deepStrictEqual(back.data, pattern(70000));
});

test("naming rules mirror the Rust core", () => {
  assert.strictEqual(FV.encryptedName("photo.jpg"), "photo.jpg.fvlt");
  assert.strictEqual(FV.decryptedName("photo.jpg.fvlt"), "photo.jpg");
  assert.strictEqual(FV.decryptedName("PHOTO.JPG.FVLT"), "PHOTO.JPG");
  assert.strictEqual(FV.decryptedName("notes.fvlt"), "notes");
  assert.strictEqual(FV.decryptedName("notes"), "notes.decrypted");
  assert.strictEqual(FV.decryptedName(".fvlt"), ".fvlt.decrypted");
  assert.strictEqual(FV.decryptedName("a/b/c.txt.fvlt"), "c.txt");
  assert.strictEqual(FV.sanitizeFileName("../../etc/passwd"), "passwd");
  assert.strictEqual(FV.sanitizeFileName("..\\..\\evil.exe"), "evil.exe");
  assert.strictEqual(FV.sanitizeFileName("CON.txt"), "_CON.txt");
  assert.strictEqual(FV.sanitizeFileName("nul"), "_nul");
  assert.strictEqual(FV.sanitizeFileName('a<b>c:d"e|f?g*h.txt'), "a_b_c_d_e_f_g_h.txt");
  assert.strictEqual(FV.sanitizeFileName("name...  "), "name");
  assert.strictEqual(FV.sanitizeFileName(""), "file");
  assert.strictEqual(FV.sanitizeFileName(".."), "file");
  assert.ok(Array.from(FV.sanitizeFileName("x".repeat(500))).length <= 200);
});

test("password strength scoring", () => {
  assert.strictEqual(FV.passwordStrength("").score, 0);
  assert.ok(FV.passwordStrength("password").score <= 1);
  assert.ok(FV.passwordStrength("12345678").score <= 1);
  assert.ok(FV.passwordStrength("aaaaaaaaaaaa").score <= 1);
  assert.ok(FV.passwordStrength("correct horse battery staple").score >= 3);
  assert.strictEqual(FV.passwordStrength("Tr0ub4dor&3xtra-Long!Passphrase").score, 4);
});

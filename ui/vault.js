"use strict";
/* FileVault web engine: the compatible profile of format v1.
 *
 * PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM via WebCrypto,
 * chunked exactly like the Rust core, so files encrypted here open in
 * the desktop app and desktop "compatible mode" files open here.
 * Desktop strong-profile files (Argon2id + XChaCha20-Poly1305) cannot
 * be opened in a browser — WebCrypto has neither algorithm — and are
 * rejected with a clear, translated message instead of a vague failure.
 *
 * The password is never stored or sent anywhere; it exists only in the
 * password field and, briefly, as bytes handed to WebCrypto.
 */

const FV = (() => {
  const MAGIC = [0x46, 0x56, 0x4c, 0x54]; // "FVLT"
  const VERSION = 1;
  const HEADER_LEN = 64;
  const CHUNK_SIZE = 65536;
  const TAG_LEN = 16;
  const PBKDF2_ITERATIONS = 600000;
  const PBKDF2_MIN = 100000;
  const PBKDF2_MAX = 5000000;
  const MIN_PASSWORD_CHARS = 8;
  const MAX_PASSWORD_BYTES = 1024;
  const MAX_NAME_BYTES = 1024;
  // The web version holds encrypted parts in memory before download.
  const MAX_WEB_BYTES = 512 * 1024 * 1024;

  function fail(code, detail) {
    const e = new Error(detail || code);
    e.code = code;
    return e;
  }

  /* ---------- file naming (mirrors the Rust core) ---------- */

  function sanitizeFileName(name) {
    const base = String(name == null ? "" : name).split(/[\\/]/).pop() || "";
    let cleaned = base.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, "_");
    cleaned = cleaned.replace(/^ +/, "").replace(/[ .]+$/, "");
    if (!cleaned || cleaned === "." || cleaned === "..") return "file";
    const stem = cleaned.split(".")[0].toUpperCase();
    const reserved = ["CON", "PRN", "AUX", "NUL",
      "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
      "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"];
    if (reserved.includes(stem)) cleaned = "_" + cleaned;
    const chars = Array.from(cleaned);
    if (chars.length > 200) {
      cleaned = chars.slice(0, 200).join("").replace(/[ .]+$/, "");
      if (!cleaned) return "file";
    }
    return cleaned;
  }

  function encryptedName(name) {
    return sanitizeFileName(name) + ".fvlt";
  }

  function decryptedName(name) {
    const base = String(name == null ? "" : name).split(/[\\/]/).pop() || "";
    if (/\.fvlt$/i.test(base) && base.length > 5) {
      const stripped = base.slice(0, -5);
      const cleaned = sanitizeFileName(stripped);
      if (cleaned !== "file" || stripped.replace(/[ .]/g, "") === "file") return cleaned;
      return "file.decrypted";
    }
    return sanitizeFileName(base) + ".decrypted";
  }

  /* ---------- password strength (advisory only) ---------- */

  const COMMON = ["password", "123456", "12345678", "qwerty", "letmein",
    "admin", "iloveyou", "football", "monkey", "dragon", "sunshine",
    "princess", "welcome", "shadow", "superman", "trustno1", "filevault"];

  function passwordStrength(pw) {
    const s = String(pw || "");
    const len = Array.from(s).length;
    let classes = 0;
    if (/[a-z]/.test(s)) classes++;
    if (/[A-Z]/.test(s)) classes++;
    if (/[0-9]/.test(s)) classes++;
    if (/[^A-Za-z0-9]/.test(s)) classes++;
    let points = 0;
    if (len >= 8) points++;
    if (len >= 12) points++;
    if (len >= 16) points++;
    if (len >= 20) points++;
    if (len >= 24) points++;
    if (len >= 32) points++;
    if (classes >= 2) points++;
    if (classes >= 3) points++;
    if (classes >= 4) points++;
    const lower = s.toLowerCase();
    if (COMMON.some((c) => lower.includes(c))) points -= 3;
    if (/(.)\1\1/.test(s)) points -= 1; // aaa
    if (/(?:abc|bcd|cde|def|123|234|345|456|567|678|789|qwerty|asdf)/i.test(s)) points -= 1;
    if (len > 0 && new Set(Array.from(s)).size <= 2) points -= 2;
    const score = Math.max(0, Math.min(4, Math.floor(points / 2)));
    return { score, length: len, classes };
  }

  /* ---------- format helpers ---------- */

  function validatePassword(password, forEncrypt) {
    if (!password) throw fail("empty_password");
    if (new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES)
      throw fail("password_too_long");
    if (forEncrypt && Array.from(password).length < MIN_PASSWORD_CHARS)
      throw fail("password_too_short");
  }

  function buildHeader(salt, noncePrefix, iterations) {
    const b = new Uint8Array(HEADER_LEN);
    const v = new DataView(b.buffer);
    b.set(MAGIC, 0);
    b[4] = VERSION;
    b[5] = 2; // compatible profile
    b.set(salt, 8);
    b.set(noncePrefix, 24);
    v.setUint32(40, iterations, true);
    v.setUint32(52, CHUNK_SIZE, true);
    v.setUint32(56, HEADER_LEN, true);
    return b;
  }

  function parseHeader(bytes) {
    if (!bytes || bytes.length < HEADER_LEN) throw fail("invalid_format", "too small");
    for (let i = 0; i < 4; i++)
      if (bytes[i] !== MAGIC[i]) throw fail("invalid_format", "missing FVLT magic");
    if (bytes[4] !== VERSION) throw fail("unsupported_version", String(bytes[4]));
    const profile = bytes[5];
    if (profile === 1) throw fail("unsupported_profile_desktop");
    if (profile !== 2) throw fail("unsupported_profile", String(profile));
    const v = new DataView(bytes.buffer, bytes.byteOffset, HEADER_LEN);
    if (bytes[6] !== 0 || bytes[7] !== 0 || v.getUint32(60, true) !== 0)
      throw fail("invalid_format", "reserved bytes");
    if (v.getUint32(56, true) !== HEADER_LEN) throw fail("invalid_format", "header length");
    const iterations = v.getUint32(40, true);
    if (iterations < PBKDF2_MIN || iterations > PBKDF2_MAX ||
        v.getUint32(44, true) !== 0 || v.getUint32(48, true) !== 0)
      throw fail("invalid_format", "KDF parameters out of range");
    const chunkSize = v.getUint32(52, true);
    if (chunkSize < 16384 || chunkSize > 1048576)
      throw fail("invalid_format", "chunk size out of range");
    return {
      profile,
      salt: bytes.slice(8, 24),
      noncePrefix: bytes.slice(24, 40),
      iterations,
      chunkSize,
      raw: bytes.slice(0, HEADER_LEN),
    };
  }

  function aad(headerRaw, index, isFinal) {
    const a = new Uint8Array(HEADER_LEN + 9);
    a.set(headerRaw, 0);
    new DataView(a.buffer).setBigUint64(HEADER_LEN, BigInt(index), true);
    a[HEADER_LEN + 8] = isFinal ? 1 : 0;
    return a;
  }

  function nonce(noncePrefix, index) {
    const n = new Uint8Array(12);
    n.set(noncePrefix.slice(0, 4), 0);
    new DataView(n.buffer).setBigUint64(4, BigInt(index), true);
    return n;
  }

  async function deriveKey(password, salt, iterations, usages) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw fail("no_webcrypto");
    const pwBytes = new TextEncoder().encode(password);
    try {
      const base = await subtle.importKey("raw", pwBytes, "PBKDF2", false, ["deriveKey"]);
      return await subtle.deriveKey(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
        base,
        { name: "AES-GCM", length: 256 },
        false,
        usages
      );
    } finally {
      pwBytes.fill(0);
    }
  }

  function record(ciphertext) {
    const out = new Uint8Array(4 + ciphertext.length);
    new DataView(out.buffer).setUint32(0, ciphertext.length, true);
    out.set(ciphertext, 4);
    return out;
  }

  /* ---------- encrypt ---------- */

  // readSlice(start, end) -> Promise<Uint8Array>; size = total bytes.
  async function encryptSource(size, readSlice, password, originalName, opts) {
    opts = opts || {};
    validatePassword(password, true);
    const iterations = opts.iterations || PBKDF2_ITERATIONS;
    if (iterations < PBKDF2_MIN || iterations > PBKDF2_MAX)
      throw fail("invalid_format", "KDF parameters out of range");
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const noncePrefix = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const header = buildHeader(salt, noncePrefix, iterations);
    const key = await deriveKey(password, salt, iterations, ["encrypt"]);
    const subtle = globalThis.crypto.subtle;
    const parts = [header];

    const name = sanitizeFileName(originalName);
    const nameBytes = new TextEncoder().encode(name);
    const meta = new Uint8Array(2 + nameBytes.length + 8);
    new DataView(meta.buffer).setUint16(0, nameBytes.length, true);
    meta.set(nameBytes, 2);
    new DataView(meta.buffer).setBigUint64(2 + nameBytes.length, BigInt(size), true);
    const metaCt = new Uint8Array(await subtle.encrypt(
      { name: "AES-GCM", iv: nonce(noncePrefix, 0), additionalData: aad(header, 0, false) },
      key, meta));
    parts.push(record(metaCt));

    const chunkCount = Math.max(1, Math.ceil(size / CHUNK_SIZE));
    for (let i = 0; i < chunkCount; i++) {
      const start = i * CHUNK_SIZE;
      const end = Math.min(size, start + CHUNK_SIZE);
      const plain = size === 0 ? new Uint8Array(0) : await readSlice(start, end);
      const isFinal = i === chunkCount - 1;
      const ct = new Uint8Array(await subtle.encrypt(
        { name: "AES-GCM", iv: nonce(noncePrefix, i + 1),
          additionalData: aad(header, i + 1, isFinal) },
        key, plain));
      parts.push(record(ct));
      if (opts.onProgress) opts.onProgress(end, size);
    }
    return { parts, originalName: name, originalSize: size, profile: 2 };
  }

  async function encryptBytes(data, password, originalName, opts) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const { parts } = await encryptSource(
      bytes.length, async (s, e) => bytes.slice(s, e), password, originalName, opts);
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  async function encryptBlob(blob, password, originalName, opts) {
    const { parts } = await encryptSource(
      blob.size,
      async (s, e) => new Uint8Array(await blob.slice(s, e).arrayBuffer()),
      password, originalName, opts);
    return new Blob(parts, { type: "application/octet-stream" });
  }

  /* ---------- decrypt ---------- */

  async function decryptSource(size, readSlice, password, opts) {
    opts = opts || {};
    validatePassword(password, false);
    if (size < HEADER_LEN) throw fail("invalid_format", "too small");
    const header = parseHeader(await readSlice(0, HEADER_LEN));

    // Scan record boundaries first so the final record is known (its
    // final-flag is part of the authenticated data) and so trailing
    // garbage or a cut-off record is rejected before decrypting.
    const records = [];
    let offset = HEADER_LEN;
    while (offset < size) {
      if (offset + 4 > size) throw fail("truncated");
      const lenBytes = await readSlice(offset, offset + 4);
      const len = new DataView(lenBytes.buffer, lenBytes.byteOffset, 4)
        .getUint32(0, true);
      if (len < TAG_LEN || len > header.chunkSize + TAG_LEN)
        throw fail("invalid_format", "record length out of range");
      if (offset + 4 + len > size) throw fail("truncated");
      records.push({ start: offset + 4, len });
      offset += 4 + len;
    }
    if (records.length < 2) throw fail("truncated");

    const key = await deriveKey(password, header.salt, header.iterations, ["decrypt"]);
    const subtle = globalThis.crypto.subtle;
    async function decryptRecord(index, isFinal) {
      const r = records[index];
      const ct = await readSlice(r.start, r.start + r.len);
      try {
        return new Uint8Array(await subtle.decrypt(
          { name: "AES-GCM", iv: nonce(header.noncePrefix, index),
            additionalData: aad(header.raw, index, isFinal) },
          key, ct));
      } catch (e) {
        throw fail("wrong_password_or_tampered");
      }
    }

    if (records[0].len > 2 + MAX_NAME_BYTES + 8 + TAG_LEN)
      throw fail("invalid_format", "metadata record too large");
    const meta = await decryptRecord(0, false);
    if (meta.length < 10) throw fail("invalid_format", "metadata too small");
    const nameLen = new DataView(meta.buffer, meta.byteOffset).getUint16(0, true);
    if (nameLen === 0 || nameLen > MAX_NAME_BYTES || meta.length !== 2 + nameLen + 8)
      throw fail("invalid_format", "metadata name length invalid");
    const rawName = new TextDecoder().decode(meta.slice(2, 2 + nameLen));
    const sizeBig = new DataView(meta.buffer, meta.byteOffset)
      .getBigUint64(2 + nameLen, true);
    if (sizeBig > BigInt(Number.MAX_SAFE_INTEGER))
      throw fail("invalid_format", "declared size too large");
    const originalSize = Number(sizeBig);

    const parts = [];
    let done = 0;
    for (let i = 1; i < records.length; i++) {
      const isFinal = i === records.length - 1;
      const plain = await decryptRecord(i, isFinal);
      if (!isFinal && plain.length !== header.chunkSize)
        throw fail("invalid_format", "non-final chunk has wrong size");
      done += plain.length;
      if (done > originalSize) throw fail("invalid_format", "size exceeds metadata");
      parts.push(plain);
      if (opts.onProgress) opts.onProgress(done, originalSize);
    }
    if (done !== originalSize) throw fail("invalid_format", "size does not match metadata");
    return {
      parts,
      originalName: sanitizeFileName(rawName),
      originalSize,
      profile: header.profile,
    };
  }

  async function decryptBytes(data, password, opts) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const res = await decryptSource(
      bytes.length, async (s, e) => bytes.slice(s, e), password, opts);
    const out = new Uint8Array(res.originalSize);
    let off = 0;
    for (const p of res.parts) { out.set(p, off); off += p.length; }
    return { data: out, name: res.originalName, size: res.originalSize, profile: res.profile };
  }

  async function decryptBlob(blob, password, opts) {
    const res = await decryptSource(
      blob.size,
      async (s, e) => new Uint8Array(await blob.slice(s, e).arrayBuffer()),
      password, opts);
    return {
      blob: new Blob(res.parts, { type: "application/octet-stream" }),
      name: res.originalName,
      size: res.originalSize,
      profile: res.profile,
    };
  }

  return {
    sanitizeFileName, encryptedName, decryptedName, passwordStrength,
    parseHeader, encryptBytes, decryptBytes, encryptBlob, decryptBlob,
    CHUNK_SIZE, HEADER_LEN, PBKDF2_ITERATIONS, MAX_WEB_BYTES,
    MIN_PASSWORD_CHARS,
  };
})();

if (typeof module !== "undefined" && module.exports) module.exports = FV;

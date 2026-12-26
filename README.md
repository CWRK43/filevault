<div align="center">

# FileVault

**Local file vault — password-encrypt files on your own device. No account, no cloud.**

![Offline: 100% local](https://img.shields.io/badge/Offline-100%25_local-5ee0c0?style=flat-square&labelColor=0a0f1e) ![Languages: EN / FA](https://img.shields.io/badge/Languages-EN_%2F_FA-ffb454?style=flat-square&labelColor=0a0f1e) ![Built with: Rust + Tauri 2](https://img.shields.io/badge/Built_with-Rust_+_Tauri_2-ff7a59?style=flat-square&labelColor=0a0f1e) ![License: MIT](https://img.shields.io/badge/License-MIT-b9c4e8?style=flat-square&labelColor=0a0f1e) ![Desktop crypto: Argon2id + XChaCha20-Poly1305](https://img.shields.io/badge/Desktop_crypto-Argon2id_+_XChaCha20-Poly1305-34d399?style=flat-square&labelColor=0a0f1e)

[🌐 Web version](https://cwrk43.github.io/filevault/) · [⬇ Desktop releases](https://github.com/CWRK43/filevault/releases) · [🧰 All CWRK43 tools](https://cwrk43.github.io/) · [فارسی](README.fa.md)

</div>

---

Drop a file, set a password, get a `.fvlt` file that only that password can open. Everything runs on your own device — no account, no cloud, no network, no telemetry.

> ⚠ **If you lose the password, the file is gone forever.** There is no recovery, no reset and no back door — that is the point. Keep the password somewhere safe, separate from the encrypted file. Before deleting any original, unlock the `.fvlt` file once to prove the password works.

## Use it

**Lock (encrypt)**

1. Drop the file onto FileVault (or choose it). One file at a time.
2. Type a long passphrase (at least 8 characters; four or five random words are ideal) and repeat it. The strength meter is advisory — length beats complexity.
3. Press **Lock file** and choose where to save. You get `yourfile.ext.fvlt`.
4. Your original is **not** changed or deleted. Test unlocking, then delete the original yourself if you want it gone.

**Unlock (decrypt)**

1. Drop the `.fvlt` file. FileVault switches to unlock mode automatically.
2. Type the same password and press **Unlock file**.
3. The original file comes back with its original name (stored inside the encrypted metadata, never in plain text).

If the output file already exists, FileVault asks before replacing it — it never overwrites silently. A wrong password, a changed file or a truncated file is rejected and leaves **no** partial output behind.

## Two profiles, one format

| | Strong (desktop default) | Compatible (web + desktop option) |
|---|---|---|
| Key derivation | Argon2id, 64 MiB, t=3, p=1 | PBKDF2-HMAC-SHA256, 600,000 iterations |
| Encryption | XChaCha20-Poly1305 | AES-256-GCM |
| Opens in desktop app | ✅ | ✅ |
| Opens in web/phone version | ❌ (browsers have no Argon2id/XChaCha) | ✅ |

Tick **Compatible mode** in the desktop app when the file also needs to open on a phone or in a browser. The web version always uses compatible mode, so its files open everywhere. A strong-mode file dropped into the web version gets a clear explanation, not a vague error.

Both profiles share format v1: a 64-byte authenticated header (magic, version, profile, random 16-byte salt, random nonce prefix, KDF parameters, chunk size), then chunked AEAD records of 64 KiB plaintext each. Every chunk uses a unique nonce (random prefix ‖ chunk index) and authenticates `header ‖ chunk index ‖ is-final`, so tampering, reordering, splicing and truncation are all detected. The first record encrypts the metadata (original name and size). Files are streamed in chunks, so the desktop app handles files far larger than RAM. The web version holds the result in memory and refuses files over 512 MB.

## Security notes — honest limits

- The password is never stored, logged or sent anywhere. Derived keys and plaintext buffers are zeroized where the code controls them; password fields are cleared after a successful operation.
- Anyone who obtains a `.fvlt` file can guess passwords offline for as long as they like. Argon2id makes each guess expensive, but **the strength of your passphrase is the whole defence**. Never reuse a password from another site.
- File name and contents are encrypted. The approximate file size and the fact that it is a FileVault file are visible.
- FileVault does not delete or securely wipe your original. On modern SSDs and phones, "deleted" data may linger; treat the original's storage accordingly.
- Crafted headers with absurd KDF parameters are rejected before any key derivation, so a hostile file cannot make the app allocate gigabytes.
- Decrypted output is written to a temporary file (owner-only permissions on Unix) and only moved into place after the whole file verifies.
- Desktop installers are **unsigned**; Windows/macOS may warn on first launch. They have not been tested on physical Windows/macOS hardware by the author.

## Platforms

- **Desktop (Tauri 2 + Rust core):** Windows, macOS (Apple Silicon + Intel), Linux — installers from [Releases](https://github.com/CWRK43/filevault/releases) on version tags.
- **Web/PWA:** any modern browser, installable and fully offline after first load (WebCrypto; HTTPS or localhost required by browsers for WebCrypto).

## Build from source

```sh
cargo test -p filevault-core          # Rust core tests
node --test tests/vault.test.js tests/ui.test.js
cargo clippy -p filevault-core --all-targets -- -D warnings
# Desktop app (needs Tauri 2 system dependencies):
cargo build -p filevault --release
node scripts/sync-web.mjs             # regenerate web/ from ui/
python3 scripts/generate-icons.py     # regenerate icons (Pillow)
```

Layout: `crates/vault` is the auditable Rust crypto core, `src-tauri` the desktop shell (four commands: file info, path check, encrypt, decrypt), `ui/` the shared bilingual interface, `web/` the generated PWA. Cross-implementation fixtures in `tests/fixtures/` prove the Rust and WebCrypto implementations open each other's files.

## License

MIT © 2026 CWRK43

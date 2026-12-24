use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use filevault_core::{
    decrypt_file, decrypt_stream, decrypted_name, encrypt_file, encrypt_stream, encrypted_name,
    sanitize_file_name, EncryptOptions, Error, Profile, CHUNK_SIZE, HEADER_LEN,
};

const PW: &str = "correct horse battery staple";

fn fast(profile: Profile) -> EncryptOptions {
    EncryptOptions {
        profile,
        overwrite: false,
        kdf_override: Some(match profile {
            Profile::Strong => (16_384, 1, 1),
            Profile::Compatible => (100_000, 0, 0),
        }),
    }
}

fn encrypt_bytes(data: &[u8], name: &str, profile: Profile) -> Vec<u8> {
    let mut out = Vec::new();
    let report = encrypt_stream(
        &mut Cursor::new(data.to_vec()),
        &mut out,
        PW,
        name,
        data.len() as u64,
        fast(profile),
        &mut |_, _| {},
    )
    .unwrap();
    assert_eq!(report.original_size, data.len() as u64);
    assert_eq!(report.output_size, out.len() as u64);
    out
}

fn decrypt_bytes(data: &[u8], password: &str) -> Result<(Vec<u8>, String), Error> {
    let mut out = Vec::new();
    let report = decrypt_stream(
        &mut Cursor::new(data.to_vec()),
        &mut out,
        password,
        &mut |_, _| {},
    )?;
    Ok((out, report.original_name))
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

#[test]
fn roundtrip_both_profiles_various_sizes() {
    for profile in [Profile::Strong, Profile::Compatible] {
        for size in [
            0usize,
            1,
            100,
            CHUNK_SIZE as usize,
            CHUNK_SIZE as usize + 1,
            200_000,
        ] {
            let data = pattern(size);
            let vault = encrypt_bytes(&data, "photo.jpg", profile);
            assert_eq!(&vault[0..4], b"FVLT");
            assert_eq!(vault[4], 1);
            assert_eq!(vault[5], profile as u8);
            let (back, name) = decrypt_bytes(&vault, PW).unwrap();
            assert_eq!(back, data, "profile {profile:?} size {size}");
            assert_eq!(name, "photo.jpg");
        }
    }
}

#[test]
fn roundtrip_large_file_and_unicode_name() {
    let data = pattern(5 * 1024 * 1024 + 123);
    let vault = encrypt_bytes(&data, "عکس خانواده.jpg", Profile::Strong);
    let (back, name) = decrypt_bytes(&vault, PW).unwrap();
    assert_eq!(back, data);
    assert_eq!(name, "عکس خانواده.jpg");
}

#[test]
fn default_kdf_parameters_are_strong() {
    let mut out = Vec::new();
    encrypt_stream(
        &mut Cursor::new(b"hello".to_vec()),
        &mut out,
        PW,
        "a.txt",
        5,
        EncryptOptions::default(),
        &mut |_, _| {},
    )
    .unwrap();
    let u32_at = |i: usize| u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]);
    assert_eq!(out[5], 1);
    assert_eq!((u32_at(40), u32_at(44), u32_at(48)), (65_536, 3, 1));
    assert_eq!(u32_at(52), CHUNK_SIZE);
    assert_eq!(u32_at(56), HEADER_LEN as u32);

    let mut out = Vec::new();
    encrypt_stream(
        &mut Cursor::new(b"hello".to_vec()),
        &mut out,
        PW,
        "a.txt",
        5,
        EncryptOptions {
            profile: Profile::Compatible,
            ..Default::default()
        },
        &mut |_, _| {},
    )
    .unwrap();
    let u32_at = |i: usize| u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]);
    assert_eq!(out[5], 2);
    assert_eq!(u32_at(40), 600_000);
}

#[test]
fn same_input_encrypts_differently_each_time() {
    let a = encrypt_bytes(b"same data", "a.txt", Profile::Strong);
    let b = encrypt_bytes(b"same data", "a.txt", Profile::Strong);
    assert_ne!(a, b, "random salt/nonce must make outputs differ");
}

#[test]
fn wrong_password_rejected_both_profiles() {
    for profile in [Profile::Strong, Profile::Compatible] {
        let vault = encrypt_bytes(b"secret contents", "a.txt", profile);
        let err = decrypt_bytes(&vault, "wrong password entirely").unwrap_err();
        assert_eq!(err.code(), "wrong_password_or_tampered");
    }
}

#[test]
fn tampering_is_detected() {
    let data = pattern(150_000);
    let vault = encrypt_bytes(&data, "a.bin", Profile::Strong);

    // Header: salt, KDF params, chunk size (all authenticated as AAD).
    for offset in [8usize, 24, 40] {
        let mut bad = vault.clone();
        bad[offset] ^= 1;
        assert_eq!(
            decrypt_bytes(&bad, PW).unwrap_err().code(),
            "wrong_password_or_tampered",
            "header offset {offset}"
        );
    }
    let mut bad = vault.clone();
    bad[52..56].copy_from_slice(&32_768u32.to_le_bytes());
    assert!(decrypt_bytes(&bad, PW).is_err(), "chunk size tamper");

    // Metadata record and data ciphertext/tag.
    for offset in [HEADER_LEN + 6, vault.len() - 1, vault.len() / 2] {
        let mut bad = vault.clone();
        bad[offset] ^= 0x40;
        assert_eq!(
            decrypt_bytes(&bad, PW).unwrap_err().code(),
            "wrong_password_or_tampered",
            "ciphertext offset {offset}"
        );
    }
}

#[test]
fn truncation_and_appended_garbage_detected() {
    let vault = encrypt_bytes(&pattern(150_000), "a.bin", Profile::Compatible);
    assert!(
        decrypt_bytes(&vault[..vault.len() - 1], PW).is_err(),
        "cut last byte"
    );
    assert!(
        decrypt_bytes(&vault[..HEADER_LEN + 10], PW).is_err(),
        "cut inside metadata"
    );
    assert!(decrypt_bytes(&vault[..10], PW).is_err(), "tiny file");
    assert!(decrypt_bytes(&[], PW).is_err(), "empty file");

    // Remove the whole final record: the new last chunk was encrypted
    // as non-final, so verification must fail.
    let mut offset = HEADER_LEN;
    let mut last_start = offset;
    while offset < vault.len() {
        last_start = offset;
        let len = u32::from_le_bytes([
            vault[offset],
            vault[offset + 1],
            vault[offset + 2],
            vault[offset + 3],
        ]) as usize;
        offset += 4 + len;
    }
    assert!(
        decrypt_bytes(&vault[..last_start], PW).is_err(),
        "final record removed"
    );

    let mut appended = vault.clone();
    appended.push(0);
    assert!(decrypt_bytes(&appended, PW).is_err(), "appended byte");
    let mut appended = vault.clone();
    appended.extend_from_slice(&16u32.to_le_bytes());
    appended.extend_from_slice(&[0u8; 16]);
    assert!(
        decrypt_bytes(&appended, PW).is_err(),
        "appended fake record"
    );
}

#[test]
fn reordered_chunks_detected() {
    let vault = encrypt_bytes(&pattern(200_000), "a.bin", Profile::Strong);
    // Locate records, swap the first two data records (indexes 1 and 2).
    let mut starts = Vec::new();
    let mut offset = HEADER_LEN;
    while offset < vault.len() {
        starts.push(offset);
        let len = u32::from_le_bytes([
            vault[offset],
            vault[offset + 1],
            vault[offset + 2],
            vault[offset + 3],
        ]) as usize;
        offset += 4 + len;
    }
    assert!(starts.len() >= 4);
    let (r1, r2, r3) = (starts[1], starts[2], starts[3]);
    let mut bad = Vec::new();
    bad.extend_from_slice(&vault[..r1]);
    bad.extend_from_slice(&vault[r2..r3]);
    bad.extend_from_slice(&vault[r1..r2]);
    bad.extend_from_slice(&vault[r3..]);
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "wrong_password_or_tampered"
    );
}

#[test]
fn invalid_headers_rejected_without_expensive_kdf() {
    let vault = encrypt_bytes(b"data", "a.txt", Profile::Strong);
    let mut bad = vault.clone();
    bad[0] = b'X';
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "invalid_format"
    );
    let mut bad = vault.clone();
    bad[4] = 99;
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "unsupported_version"
    );
    let mut bad = vault.clone();
    bad[5] = 9;
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "unsupported_profile"
    );
    let mut bad = vault.clone();
    bad[6] = 1;
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "invalid_format"
    );
    // Crafted huge Argon2 memory must be refused before deriving.
    let mut bad = vault.clone();
    bad[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "invalid_format"
    );
    let mut bad = vault.clone();
    bad[52..56].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "invalid_format"
    );

    let vault = encrypt_bytes(b"data", "a.txt", Profile::Compatible);
    let mut bad = vault.clone();
    bad[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "invalid_format"
    );
    let mut bad = vault;
    bad[40..44].copy_from_slice(&10u32.to_le_bytes());
    assert_eq!(
        decrypt_bytes(&bad, PW).unwrap_err().code(),
        "invalid_format"
    );
}

#[test]
fn password_rules() {
    let mut out = Vec::new();
    let err = encrypt_stream(
        &mut Cursor::new(b"x".to_vec()),
        &mut out,
        "short",
        "a.txt",
        1,
        fast(Profile::Strong),
        &mut |_, _| {},
    )
    .unwrap_err();
    assert_eq!(err.code(), "password_too_short");
    let err = encrypt_stream(
        &mut Cursor::new(b"x".to_vec()),
        &mut out,
        "",
        "a.txt",
        1,
        fast(Profile::Strong),
        &mut |_, _| {},
    )
    .unwrap_err();
    assert_eq!(err.code(), "empty_password");
    let vault = encrypt_bytes(b"x", "a.txt", Profile::Strong);
    assert_eq!(
        decrypt_bytes(&vault, "").unwrap_err().code(),
        "empty_password"
    );
}

#[test]
fn progress_reports_completion() {
    let data = pattern(150_000);
    let mut seen = Vec::new();
    let mut out = Vec::new();
    encrypt_stream(
        &mut Cursor::new(data.clone()),
        &mut out,
        PW,
        "a.bin",
        data.len() as u64,
        fast(Profile::Strong),
        &mut |done, total| seen.push((done, total)),
    )
    .unwrap();
    assert_eq!(seen.last(), Some(&(150_000, 150_000)));
    assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0));
}

#[test]
fn metadata_name_is_sanitized() {
    let vault = encrypt_bytes(b"x", "../../etc/passwd", Profile::Strong);
    assert_eq!(decrypt_bytes(&vault, PW).unwrap().1, "passwd");
    let vault = encrypt_bytes(b"x", "..\\..\\evil.exe", Profile::Strong);
    assert_eq!(decrypt_bytes(&vault, PW).unwrap().1, "evil.exe");
}

#[test]
fn naming_rules() {
    assert_eq!(encrypted_name("photo.jpg"), "photo.jpg.fvlt");
    assert_eq!(decrypted_name("photo.jpg.fvlt"), "photo.jpg");
    assert_eq!(decrypted_name("PHOTO.JPG.FVLT"), "PHOTO.JPG");
    assert_eq!(decrypted_name("notes.fvlt"), "notes");
    assert_eq!(decrypted_name("notes"), "notes.decrypted");
    assert_eq!(decrypted_name(".fvlt"), ".fvlt.decrypted");
    assert_eq!(decrypted_name("a/b/c.txt.fvlt"), "c.txt");
    assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
    assert_eq!(sanitize_file_name("CON.txt"), "_CON.txt");
    assert_eq!(sanitize_file_name("nul"), "_nul");
    assert_eq!(
        sanitize_file_name("a<b>c:d\"e|f?g*h.txt"),
        "a_b_c_d_e_f_g_h.txt"
    );
    assert_eq!(sanitize_file_name("name...  "), "name");
    assert_eq!(sanitize_file_name(""), "file");
    assert_eq!(sanitize_file_name(".."), "file");
    assert!(sanitize_file_name(&"x".repeat(500)).chars().count() <= 200);
}

/* ---------- file API ---------- */

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("filevault-test-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn file_roundtrip_and_original_untouched() {
    let dir = temp_dir();
    let input = dir.join("doc.txt");
    let vault_path = dir.join("doc.txt.fvlt");
    let back = dir.join("doc-restored.txt");
    fs::write(&input, b"hello vault").unwrap();
    encrypt_file(
        &input,
        &vault_path,
        PW,
        fast(Profile::Strong),
        &mut |_, _| {},
    )
    .unwrap();
    assert_eq!(
        fs::read(&input).unwrap(),
        b"hello vault",
        "original untouched"
    );
    let report = decrypt_file(&vault_path, &back, PW, false, &mut |_, _| {}).unwrap();
    assert_eq!(report.original_name, "doc.txt");
    assert_eq!(fs::read(&back).unwrap(), b"hello vault");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&back).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "decrypted file is owner-only");
    }
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn overwrite_refused_without_confirmation() {
    let dir = temp_dir();
    let input = dir.join("a.txt");
    let output = dir.join("a.txt.fvlt");
    fs::write(&input, b"new data").unwrap();
    fs::write(&output, b"precious existing").unwrap();
    let err = encrypt_file(&input, &output, PW, fast(Profile::Strong), &mut |_, _| {}).unwrap_err();
    assert_eq!(err.code(), "already_exists");
    assert_eq!(
        fs::read(&output).unwrap(),
        b"precious existing",
        "not overwritten"
    );

    let mut opts = fast(Profile::Strong);
    opts.overwrite = true;
    encrypt_file(&input, &output, PW, opts, &mut |_, _| {}).unwrap();
    assert_ne!(fs::read(&output).unwrap(), b"precious existing");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn same_file_and_directory_refused() {
    let dir = temp_dir();
    let input = dir.join("a.txt");
    fs::write(&input, b"data").unwrap();
    let mut opts = fast(Profile::Strong);
    opts.overwrite = true;
    let err = encrypt_file(&input, &input, PW, opts, &mut |_, _| {}).unwrap_err();
    assert_eq!(err.code(), "same_file");
    assert_eq!(fs::read(&input).unwrap(), b"data");
    let err = encrypt_file(
        &dir,
        &dir.join("x.fvlt"),
        PW,
        fast(Profile::Strong),
        &mut |_, _| {},
    )
    .unwrap_err();
    assert_eq!(err.code(), "not_a_file");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn failed_decrypt_leaves_no_output_or_temp() {
    let dir = temp_dir();
    let input = dir.join("a.txt");
    let vault_path = dir.join("a.txt.fvlt");
    let back = dir.join("a-restored.txt");
    fs::write(&input, pattern(100_000)).unwrap();
    encrypt_file(
        &input,
        &vault_path,
        PW,
        fast(Profile::Compatible),
        &mut |_, _| {},
    )
    .unwrap();
    let err = decrypt_file(
        &vault_path,
        &back,
        "wrong password here",
        false,
        &mut |_, _| {},
    )
    .unwrap_err();
    assert_eq!(err.code(), "wrong_password_or_tampered");
    assert!(!back.exists(), "no plausible-looking partial output");
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".part-"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
    fs::remove_dir_all(&dir).ok();
}

fn base64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let n =
            (val(chunk[0]) << 18) | (val(chunk[1]) << 12) | (val(chunk[2]) << 6) | val(chunk[3]);
        out.push((n >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    out
}

/// Cross-implementation proof: this fixture was encrypted by the web
/// version (WebCrypto PBKDF2 + AES-256-GCM, ui/vault.js) with password
/// "correct horse battery staple"; the Rust core must open it.
/// Plaintext: 70,000 bytes, byte i = (i*31+7) % 251, name fixture.bin.
#[test]
fn decrypts_web_encrypted_fixture() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/web-encrypted.b64"
    );
    let vault = base64_decode(&fs::read_to_string(path).unwrap());
    let (back, name) = decrypt_bytes(&vault, PW).unwrap();
    assert_eq!(name, "fixture.bin");
    assert_eq!(back, pattern(70_000));
}

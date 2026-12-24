//! FileVault core: local, password-based file encryption.
//!
//! Format v1 (all integers little-endian, header is 64 bytes):
//! ```text
//! offset  size  field
//! 0       4     magic "FVLT"
//! 4       1     format version (= 1)
//! 5       1     profile (1 = strong/desktop, 2 = compatible/web)
//! 6       2     reserved, must be 0
//! 8       16    random KDF salt
//! 24      16    random nonce prefix
//! 40      4     KDF parameter 1 (Argon2id memory KiB, or PBKDF2 iterations)
//! 44      4     KDF parameter 2 (Argon2id time cost, or 0)
//! 48      4     KDF parameter 3 (Argon2id lanes, or 0)
//! 52      4     plaintext chunk size
//! 56      4     header length (= 64)
//! 60      4     reserved, must be 0
//! ```
//! After the header comes a sequence of records, each
//! `u32 ciphertext_len || ciphertext` where the ciphertext includes the
//! 16-byte AEAD tag. Record 0 encrypts the metadata (original file name
//! and size); the remaining records encrypt the file in chunks, so files
//! far larger than RAM can be processed by streaming.
//!
//! Every chunk uses a unique nonce (random prefix || chunk index) and
//! additional authenticated data `header || chunk_index || is_final`.
//! That authenticates the header and makes reordering, splicing and
//! truncation detectable: a truncated file's last surviving chunk was
//! encrypted as non-final and fails verification at end-of-file.
//!
//! Profiles:
//! * Strong (desktop default): Argon2id (64 MiB, t=3, p=1) +
//!   XChaCha20-Poly1305, 24-byte nonce = 16-byte prefix || index.
//! * Compatible (web/PWA, and an explicit desktop option): PBKDF2-HMAC-
//!   SHA256 (600,000 iterations) + AES-256-GCM, 12-byte nonce =
//!   4-byte prefix || index. This is exactly what WebCrypto can do, so
//!   compatible files open in the browser version and vice versa. This
//!   Rust core can decrypt both profiles; the web version can only
//!   decrypt the compatible profile and says so plainly.
//!
//! The password is never stored. Derived keys and plaintext buffers are
//! zeroized where this crate controls them. There is no recovery: a lost
//! password means the data is gone, by design.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{Key as ChaKey, XChaCha20Poly1305, XNonce};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8; 4] = b"FVLT";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 64;
pub const CHUNK_SIZE: u32 = 65_536;
pub const TAG_LEN: usize = 16;
pub const EXTENSION: &str = "fvlt";
pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_NAME_BYTES: usize = 1024;

// Accepted parameter ranges when reading a header. The upper bounds stop
// a crafted file from making the app allocate gigabytes or spin for
// minutes before the password is even checked.
const ARGON_M_MIN_KIB: u32 = 8_192;
const ARGON_M_MAX_KIB: u32 = 524_288; // 512 MiB
const ARGON_T_MIN: u32 = 1;
const ARGON_T_MAX: u32 = 10;
const ARGON_P_MIN: u32 = 1;
const ARGON_P_MAX: u32 = 4;
const PBKDF2_ITER_MIN: u32 = 100_000;
const PBKDF2_ITER_MAX: u32 = 5_000_000;
const CHUNK_MIN: u32 = 16_384;
const CHUNK_MAX: u32 = 1_048_576;

/// Encryption profile stored in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Argon2id + XChaCha20-Poly1305 (desktop default).
    Strong = 1,
    /// PBKDF2-HMAC-SHA256 + AES-256-GCM (WebCrypto-compatible).
    Compatible = 2,
}

impl Profile {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Profile::Strong),
            2 => Some(Profile::Compatible),
            _ => None,
        }
    }
    /// (param1, param2, param3) defaults written into new files.
    fn default_kdf(self) -> (u32, u32, u32) {
        match self {
            // Argon2id: 64 MiB, 3 passes, 1 lane (above the OWASP
            // minimum of 19 MiB / t=2 / p=1).
            Profile::Strong => (65_536, 3, 1),
            // PBKDF2-HMAC-SHA256: 600,000 iterations (OWASP 2023).
            Profile::Compatible => (600_000, 0, 0),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptOptions {
    pub profile: Profile,
    pub overwrite: bool,
    /// Override KDF parameters (validated against the same ranges used
    /// when reading). Intended for tests; the UI always uses defaults.
    pub kdf_override: Option<(u32, u32, u32)>,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            profile: Profile::Strong,
            overwrite: false,
            kdf_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Sanitized original file name (from encrypted metadata on decrypt).
    pub original_name: String,
    pub original_size: u64,
    pub output_size: u64,
    pub profile: Profile,
}

#[derive(Debug)]
pub enum Error {
    EmptyPassword,
    PasswordTooShort,
    PasswordTooLong,
    InvalidFormat(&'static str),
    UnsupportedVersion(u8),
    UnsupportedProfile(u8),
    /// AEAD verification failed: wrong password or tampered data.
    /// These are indistinguishable by design.
    WrongPasswordOrTampered,
    Truncated,
    AlreadyExists,
    SameFile,
    NotAFile,
    Io(io::Error),
}

impl Error {
    /// Stable machine-readable code; the UI translates it.
    pub fn code(&self) -> &'static str {
        match self {
            Error::EmptyPassword => "empty_password",
            Error::PasswordTooShort => "password_too_short",
            Error::PasswordTooLong => "password_too_long",
            Error::InvalidFormat(_) => "invalid_format",
            Error::UnsupportedVersion(_) => "unsupported_version",
            Error::UnsupportedProfile(_) => "unsupported_profile",
            Error::WrongPasswordOrTampered => "wrong_password_or_tampered",
            Error::Truncated => "truncated",
            Error::AlreadyExists => "already_exists",
            Error::SameFile => "same_file",
            Error::NotAFile => "not_a_file",
            Error::Io(_) => "io",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::EmptyPassword => write!(f, "password is empty"),
            Error::PasswordTooShort => {
                write!(
                    f,
                    "password must be at least {MIN_PASSWORD_CHARS} characters"
                )
            }
            Error::PasswordTooLong => write!(f, "password is too long"),
            Error::InvalidFormat(why) => write!(f, "not a valid FileVault file: {why}"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            Error::UnsupportedProfile(p) => write!(f, "unsupported profile {p}"),
            Error::WrongPasswordOrTampered => {
                write!(f, "wrong password, or the file was changed or damaged")
            }
            Error::Truncated => write!(f, "file is truncated"),
            Error::AlreadyExists => write!(f, "output file already exists"),
            Error::SameFile => write!(f, "input and output are the same file"),
            Error::NotAFile => write!(f, "input is not a regular file"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Truncated
        } else {
            Error::Io(e)
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
struct Header {
    profile: Profile,
    salt: [u8; 16],
    nonce_prefix: [u8; 16],
    kdf: (u32, u32, u32),
    chunk_size: u32,
}

impl Header {
    fn new(profile: Profile, kdf: (u32, u32, u32)) -> Result<Self> {
        validate_kdf(profile, kdf)?;
        let mut salt = [0u8; 16];
        let mut nonce_prefix = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| Error::InvalidFormat("random source failed"))?;
        getrandom::fill(&mut nonce_prefix)
            .map_err(|_| Error::InvalidFormat("random source failed"))?;
        Ok(Self {
            profile,
            salt,
            nonce_prefix,
            kdf,
            chunk_size: CHUNK_SIZE,
        })
    }

    fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(MAGIC);
        b[4] = VERSION;
        b[5] = self.profile as u8;
        b[8..24].copy_from_slice(&self.salt);
        b[24..40].copy_from_slice(&self.nonce_prefix);
        b[40..44].copy_from_slice(&self.kdf.0.to_le_bytes());
        b[44..48].copy_from_slice(&self.kdf.1.to_le_bytes());
        b[48..52].copy_from_slice(&self.kdf.2.to_le_bytes());
        b[52..56].copy_from_slice(&self.chunk_size.to_le_bytes());
        b[56..60].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        b
    }

    fn parse(b: &[u8; HEADER_LEN]) -> Result<Self> {
        if &b[0..4] != MAGIC {
            return Err(Error::InvalidFormat("missing FVLT magic"));
        }
        if b[4] != VERSION {
            return Err(Error::UnsupportedVersion(b[4]));
        }
        let profile = Profile::from_u8(b[5]).ok_or(Error::UnsupportedProfile(b[5]))?;
        if b[6..8] != [0, 0] || b[60..64] != [0, 0, 0, 0] {
            return Err(Error::InvalidFormat("reserved header bytes are not zero"));
        }
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        if u32_at(56) != HEADER_LEN as u32 {
            return Err(Error::InvalidFormat("unexpected header length"));
        }
        let kdf = (u32_at(40), u32_at(44), u32_at(48));
        validate_kdf(profile, kdf)?;
        let chunk_size = u32_at(52);
        if !(CHUNK_MIN..=CHUNK_MAX).contains(&chunk_size) {
            return Err(Error::InvalidFormat("chunk size out of range"));
        }
        let mut salt = [0u8; 16];
        let mut nonce_prefix = [0u8; 16];
        salt.copy_from_slice(&b[8..24]);
        nonce_prefix.copy_from_slice(&b[24..40]);
        Ok(Self {
            profile,
            salt,
            nonce_prefix,
            kdf,
            chunk_size,
        })
    }
}

fn validate_kdf(profile: Profile, kdf: (u32, u32, u32)) -> Result<()> {
    let ok = match profile {
        Profile::Strong => {
            (ARGON_M_MIN_KIB..=ARGON_M_MAX_KIB).contains(&kdf.0)
                && (ARGON_T_MIN..=ARGON_T_MAX).contains(&kdf.1)
                && (ARGON_P_MIN..=ARGON_P_MAX).contains(&kdf.2)
        }
        Profile::Compatible => {
            (PBKDF2_ITER_MIN..=PBKDF2_ITER_MAX).contains(&kdf.0) && kdf.1 == 0 && kdf.2 == 0
        }
    };
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidFormat("KDF parameters out of range"))
    }
}

fn validate_password(password: &str, for_encrypt: bool) -> Result<()> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Error::PasswordTooLong);
    }
    if for_encrypt && password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::PasswordTooShort);
    }
    Ok(())
}

fn derive_key(password: &str, header: &Header) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    match header.profile {
        Profile::Strong => {
            let params = Params::new(header.kdf.0, header.kdf.1, header.kdf.2, Some(32))
                .map_err(|_| Error::InvalidFormat("bad Argon2 parameters"))?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon
                .hash_password_into(password.as_bytes(), &header.salt, &mut *key)
                .map_err(|_| Error::InvalidFormat("key derivation failed"))?;
        }
        Profile::Compatible => {
            pbkdf2::pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                &header.salt,
                header.kdf.0,
                &mut *key,
            );
        }
    }
    Ok(key)
}

fn aad(header_bytes: &[u8; HEADER_LEN], index: u64, is_final: bool) -> Vec<u8> {
    let mut a = Vec::with_capacity(HEADER_LEN + 9);
    a.extend_from_slice(header_bytes);
    a.extend_from_slice(&index.to_le_bytes());
    a.push(u8::from(is_final));
    a
}

fn encrypt_chunk(
    key: &[u8; 32],
    header: &Header,
    header_bytes: &[u8; HEADER_LEN],
    index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let aad = aad(header_bytes, index, is_final);
    let payload = Payload {
        msg: plaintext,
        aad: &aad,
    };
    let ct = match header.profile {
        Profile::Strong => {
            let cipher = XChaCha20Poly1305::new(ChaKey::from_slice(key));
            let mut nonce = [0u8; 24];
            nonce[..16].copy_from_slice(&header.nonce_prefix);
            nonce[16..].copy_from_slice(&index.to_le_bytes());
            cipher.encrypt(XNonce::from_slice(&nonce), payload)
        }
        Profile::Compatible => {
            let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(key));
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&header.nonce_prefix[..4]);
            nonce[4..].copy_from_slice(&index.to_le_bytes());
            cipher.encrypt(AesNonce::from_slice(&nonce), payload)
        }
    };
    ct.map_err(|_| Error::InvalidFormat("encryption failed"))
}

fn decrypt_chunk(
    key: &[u8; 32],
    header: &Header,
    header_bytes: &[u8; HEADER_LEN],
    index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let aad = aad(header_bytes, index, is_final);
    let payload = Payload {
        msg: ciphertext,
        aad: &aad,
    };
    let pt = match header.profile {
        Profile::Strong => {
            let cipher = XChaCha20Poly1305::new(ChaKey::from_slice(key));
            let mut nonce = [0u8; 24];
            nonce[..16].copy_from_slice(&header.nonce_prefix);
            nonce[16..].copy_from_slice(&index.to_le_bytes());
            cipher.decrypt(XNonce::from_slice(&nonce), payload)
        }
        Profile::Compatible => {
            let cipher = Aes256Gcm::new(AesKey::<Aes256Gcm>::from_slice(key));
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&header.nonce_prefix[..4]);
            nonce[4..].copy_from_slice(&index.to_le_bytes());
            cipher.decrypt(AesNonce::from_slice(&nonce), payload)
        }
    };
    pt.map(Zeroizing::new)
        .map_err(|_| Error::WrongPasswordOrTampered)
}

fn write_record<W: Write>(w: &mut W, ciphertext: &[u8]) -> Result<u64> {
    let len =
        u32::try_from(ciphertext.len()).map_err(|_| Error::InvalidFormat("chunk too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(ciphertext)?;
    Ok(4 + ciphertext.len() as u64)
}

/// Read one record. `Ok(None)` only at a clean end-of-file boundary.
fn read_record<R: Read>(r: &mut R, max_len: usize) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read = 0;
    while read < 4 {
        match r.read(&mut len_buf[read..])? {
            0 if read == 0 => return Ok(None),
            0 => return Err(Error::Truncated),
            n => read += n,
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len < TAG_LEN || len > max_len {
        return Err(Error::InvalidFormat("record length out of range"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn read_chunk<R: Read>(r: &mut R, size: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; size]);
    let mut read = 0;
    while read < size {
        match r.read(&mut buf[read..])? {
            0 => break,
            n => read += n,
        }
    }
    buf.truncate(read);
    Ok(buf)
}

/// Encrypt a stream. `original_size` must match the bytes actually read;
/// it is stored in the encrypted metadata and checked on decrypt.
/// On error the writer may hold partial output — file callers write to a
/// temporary file and delete it (see [`encrypt_file`]).
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    password: &str,
    original_name: &str,
    original_size: u64,
    options: EncryptOptions,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Report> {
    validate_password(password, true)?;
    let kdf = options
        .kdf_override
        .unwrap_or_else(|| options.profile.default_kdf());
    let header = Header::new(options.profile, kdf)?;
    let header_bytes = header.to_bytes();
    let key = derive_key(password, &header)?;

    let name = sanitize_file_name(original_name);
    let mut written = 0u64;
    writer.write_all(&header_bytes)?;
    written += HEADER_LEN as u64;

    // Record 0: encrypted metadata (name + size). Never final.
    let mut meta = Zeroizing::new(Vec::with_capacity(2 + name.len() + 8));
    meta.extend_from_slice(&(name.len() as u16).to_le_bytes());
    meta.extend_from_slice(name.as_bytes());
    meta.extend_from_slice(&original_size.to_le_bytes());
    let ct = encrypt_chunk(&key, &header, &header_bytes, 0, false, &meta)?;
    written += write_record(writer, &ct)?;

    // Data records with one chunk of read-ahead so the last chunk can be
    // marked final in its AAD (truncation detection).
    let chunk = header.chunk_size as usize;
    let mut index: u64 = 1;
    let mut done: u64 = 0;
    let mut current = read_chunk(reader, chunk)?;
    loop {
        let next = if current.len() == chunk {
            read_chunk(reader, chunk)?
        } else {
            Zeroizing::new(Vec::new())
        };
        let is_final = next.is_empty();
        let ct = encrypt_chunk(&key, &header, &header_bytes, index, is_final, &current)?;
        written += write_record(writer, &ct)?;
        done += current.len() as u64;
        progress(done, original_size);
        if is_final {
            break;
        }
        index = index
            .checked_add(1)
            .ok_or(Error::InvalidFormat("file too large"))?;
        current = next;
    }
    if done != original_size {
        return Err(Error::InvalidFormat("input size changed while encrypting"));
    }
    writer.flush()?;
    Ok(Report {
        original_name: name,
        original_size,
        output_size: written,
        profile: header.profile,
    })
}

/// Decrypt a stream. On error the writer may hold partial plaintext —
/// file callers write to a temporary file and delete it on any error,
/// so a wrong password never leaves a plausible-looking output behind.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    password: &str,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Report> {
    validate_password(password, false)?;
    let mut header_bytes = [0u8; HEADER_LEN];
    // A short file is an invalid format, not a bare truncation, when it
    // cannot even hold a header.
    let mut read = 0;
    while read < HEADER_LEN {
        match reader.read(&mut header_bytes[read..])? {
            0 => return Err(Error::InvalidFormat("file is too small")),
            n => read += n,
        }
    }
    let header = Header::parse(&header_bytes)?;
    let key = derive_key(password, &header)?;
    let max_record = header.chunk_size as usize + TAG_LEN;

    // One record of look-ahead: a record is final iff nothing follows it.
    let metadata_record = read_record(reader, max_record)?.ok_or(Error::Truncated)?;
    let mut next = read_record(reader, max_record)?;

    // Record 0: metadata. It must not be the only record.
    if next.is_none() {
        return Err(Error::Truncated);
    }
    if metadata_record.len() > 2 + MAX_NAME_BYTES + 8 + TAG_LEN {
        return Err(Error::InvalidFormat("metadata record too large"));
    }
    let meta = decrypt_chunk(&key, &header, &header_bytes, 0, false, &metadata_record)?;
    if meta.len() < 2 + 8 {
        return Err(Error::InvalidFormat("metadata too small"));
    }
    let name_len = u16::from_le_bytes([meta[0], meta[1]]) as usize;
    if name_len == 0 || name_len > MAX_NAME_BYTES || meta.len() != 2 + name_len + 8 {
        return Err(Error::InvalidFormat("metadata name length invalid"));
    }
    let raw_name = String::from_utf8_lossy(&meta[2..2 + name_len]).into_owned();
    let original_name = sanitize_file_name(&raw_name);
    let mut size_buf = [0u8; 8];
    size_buf.copy_from_slice(&meta[2 + name_len..2 + name_len + 8]);
    let original_size = u64::from_le_bytes(size_buf);
    drop(meta);

    let mut index: u64 = 1;
    let mut done: u64 = 0;
    let mut written: u64 = 0;
    loop {
        let record = next.take().ok_or(Error::Truncated)?;
        let following = read_record(reader, max_record)?;
        let is_final = following.is_none();
        let pt = decrypt_chunk(&key, &header, &header_bytes, index, is_final, &record)?;
        if !is_final && pt.len() != header.chunk_size as usize {
            return Err(Error::InvalidFormat("non-final chunk has wrong size"));
        }
        writer.write_all(&pt)?;
        written += pt.len() as u64;
        done += pt.len() as u64;
        if done > original_size {
            return Err(Error::InvalidFormat("decrypted size exceeds metadata"));
        }
        progress(done, original_size);
        if is_final {
            break;
        }
        index = index
            .checked_add(1)
            .ok_or(Error::InvalidFormat("file too large"))?;
        next = following;
    }
    if done != original_size {
        return Err(Error::InvalidFormat(
            "decrypted size does not match metadata",
        ));
    }
    writer.flush()?;
    Ok(Report {
        original_name,
        original_size,
        output_size: written,
        profile: header.profile,
    })
}

fn check_paths(input: &Path, output: &Path, overwrite: bool) -> Result<()> {
    let meta = fs::metadata(input)?;
    if !meta.is_file() {
        return Err(Error::NotAFile);
    }
    if let Ok(canon_in) = fs::canonicalize(input) {
        let canon_out = fs::canonicalize(output).ok().or_else(|| {
            let parent = output.parent().filter(|p| !p.as_os_str().is_empty());
            let parent = parent.unwrap_or_else(|| Path::new("."));
            let name = output.file_name()?;
            fs::canonicalize(parent).ok().map(|p| p.join(name))
        });
        if canon_out.as_deref() == Some(canon_in.as_path()) {
            return Err(Error::SameFile);
        }
    }
    if !overwrite && fs::symlink_metadata(output).is_ok() {
        return Err(Error::AlreadyExists);
    }
    Ok(())
}

fn temp_path_for(output: &Path) -> Result<PathBuf> {
    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).map_err(|_| Error::InvalidFormat("random source failed"))?;
    let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let name = output
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    Ok(parent.join(format!(".{name}.part-{suffix}")))
}

fn create_temp(output: &Path) -> Result<(PathBuf, File)> {
    for _ in 0..16 {
        let path = temp_path_for(output)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Err(Error::InvalidFormat("could not create temporary file"))
}

/// Write via a temporary file in the output directory, then rename.
/// The destination is only replaced after the whole operation succeeds;
/// on any error the temporary file is removed.
fn atomic_output<F>(output: &Path, overwrite: bool, f: F) -> Result<Report>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<Report>,
{
    let (temp_path, file) = create_temp(output)?;
    let result = (|| -> Result<Report> {
        let mut writer = BufWriter::with_capacity(128 * 1024, file);
        let mut report = f(&mut writer)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        drop(writer);
        if overwrite && fs::symlink_metadata(output).is_ok() {
            // The completed replacement already exists beside it; this
            // removal is the one non-atomic instant (Windows rename
            // cannot replace an existing file).
            fs::remove_file(output)?;
        }
        fs::rename(&temp_path, output)?;
        report.output_size = fs::metadata(output)
            .map(|m| m.len())
            .unwrap_or(report.output_size);
        Ok(report)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

pub fn encrypt_file(
    input: &Path,
    output: &Path,
    password: &str,
    options: EncryptOptions,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Report> {
    validate_password(password, true)?;
    check_paths(input, output, options.overwrite)?;
    let size = fs::metadata(input)?.len();
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let mut reader = BufReader::with_capacity(128 * 1024, File::open(input)?);
    atomic_output(output, options.overwrite, |writer| {
        encrypt_stream(
            &mut reader,
            writer,
            password,
            &name,
            size,
            options,
            progress,
        )
    })
}

pub fn decrypt_file(
    input: &Path,
    output: &Path,
    password: &str,
    overwrite: bool,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Report> {
    validate_password(password, false)?;
    check_paths(input, output, overwrite)?;
    let mut reader = BufReader::with_capacity(128 * 1024, File::open(input)?);
    atomic_output(output, overwrite, |writer| {
        decrypt_stream(&mut reader, writer, password, progress)
    })
}

/// Make a file name safe to suggest/write on every platform: strip any
/// directory part (path traversal), control and Windows-illegal
/// characters, trailing dots/spaces, and reserved device names.
pub fn sanitize_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut cleaned: String = base
        .chars()
        .map(|c| {
            if (c as u32) < 0x20 || c as u32 == 0x7f || "<>:\"|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    cleaned = cleaned.trim_start_matches(' ').to_string();
    while cleaned.ends_with([' ', '.']) {
        cleaned.pop();
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "file".to_string();
    }
    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        cleaned = format!("_{cleaned}");
    }
    if cleaned.chars().count() > 200 {
        cleaned = cleaned.chars().take(200).collect();
        while cleaned.ends_with([' ', '.']) {
            cleaned.pop();
        }
        if cleaned.is_empty() {
            return "file".to_string();
        }
    }
    cleaned
}

/// `photo.jpg` -> `photo.jpg.fvlt`
pub fn encrypted_name(name: &str) -> String {
    format!("{}.{}", sanitize_file_name(name), EXTENSION)
}

/// `photo.jpg.fvlt` -> `photo.jpg`; anything else gets `.decrypted`
/// appended so a decrypt can never silently target the vault itself.
pub fn decrypted_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let lower = base.to_ascii_lowercase();
    if lower.ends_with(&format!(".{EXTENSION}")) && base.len() > EXTENSION.len() + 1 {
        let stripped = &base[..base.len() - EXTENSION.len() - 1];
        let cleaned = sanitize_file_name(stripped);
        if cleaned != "file" || stripped.trim_matches([' ', '.']) == "file" {
            return cleaned;
        }
        return "file.decrypted".to_string();
    }
    format!("{}.decrypted", sanitize_file_name(base))
}

/// Best-effort wipe of a password buffer owned by the caller.
pub fn wipe(s: &mut String) {
    s.zeroize();
}

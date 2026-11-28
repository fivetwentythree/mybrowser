//! Pairing the relay with browsers (cli/src/relay/browser-pairing.ts; the extension's half is
//! src/background/pairing.ts). `pair` mints a short single-use code, kept only as a slow hash; an extension exchanges
//! it once over ephemeral ECDH for a token of its own, then proves the token with HMACs over fresh nonces on every
//! connection.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::paths::{self, Paths};
use crate::util::{b64url, from_b64url, now_ms, random_bytes};

pub const CONTEXT: &str = "mybrowser-pairing-v3";
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LENGTH: usize = 8;
const CODE_KEY_ITERATIONS: u32 = 100_000;
pub const PAIRING_CODE_TTL_MS: u64 = 10 * 60_000;
pub const BUNDLED_PAIRING_CODE_TTL_MS: u64 = 60 * 60_000;
pub const MAX_PAIRING_FAILURES: u32 = 5;
const MAX_PENDING_CODES: usize = 5;

const FRAME_VERSION: u8 = 0x01;
const DIR_RELAY_TO_EXT: u8 = 0x01;
const DIR_EXT_TO_RELAY: u8 = 0x02;
const MAX_FRAME_SEQ: u64 = (1u64 << 53) - 1;

/// The pairing files are one JSON map (or list) each, changed by reading it, editing it and writing it back. Two
/// changes at once — whether across threads in the relay or across processes (`mybrowser pair` vs the relay) —
/// would otherwise overwrite each other. `pairing_writes` holds both an in-process mutex and an OS advisory `flock`
/// on `<data>/.pairing.lock`.
static PAIRING_WRITES: Mutex<()> = Mutex::new(());

struct PairingWriteGuard {
    #[cfg(unix)]
    _file: Option<std::fs::File>,
    _mutex: std::sync::MutexGuard<'static, ()>,
}

fn pairing_writes(paths: &Paths) -> PairingWriteGuard {
    let _mutex = PAIRING_WRITES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    #[cfg(unix)]
    let _file = {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = paths::ensure_private_dir(&paths.data);
        let lock_path = paths.data.join(".pairing.lock");
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).mode(0o600).open(&lock_path).ok();
        if let Some(ref f) = file {
            loop {
                // SAFETY: `f` is an open file descriptor owned by this guard; `LOCK_EX` takes no pointers.
                let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
        file
    };
    PairingWriteGuard {
        #[cfg(unix)]
        _file,
        _mutex,
    }
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

// ---- codes ----------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PendingCodes {
    #[serde(default)]
    codes: Vec<PendingCode>,
    #[serde(default)]
    failures: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingCode {
    key: String,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<String>,
}

/// A typed code in canonical form (8 characters, I/L read as 1, O as 0), or None.
pub fn normalize_pairing_code(input: &str) -> Option<String> {
    let code: String = input
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        })
        .collect();
    (code.len() == CODE_LENGTH && code.bytes().all(|b| CROCKFORD.contains(&b))).then_some(code)
}

/// ABCD-EFGH
pub fn format_pairing_code(code: &str) -> String {
    code.as_bytes().chunks(4).map(|chunk| String::from_utf8_lossy(chunk).into_owned()).collect::<Vec<_>>().join("-")
}

/// The slow hash both sides derive and the relay stores: PBKDF2-SHA256, hex.
pub fn pairing_code_key(code: &str) -> String {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(code.as_bytes(), format!("{CONTEXT}|code").as_bytes(), CODE_KEY_ITERATIONS, &mut key);
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_pending(paths: &Paths, now: u64) -> PendingCodes {
    let mut pending: PendingCodes = paths::read_json(&paths.pairing_codes()).unwrap_or_default();
    pending.codes.retain(|entry| entry.key.len() == 64 && entry.key.bytes().all(|b| b.is_ascii_hexdigit()) && entry.expires_at >= now);
    pending
}

fn write_pending(paths: &Paths, pending: &PendingCodes) -> std::io::Result<()> {
    if pending.codes.is_empty() && pending.failures == 0 {
        let _ = std::fs::remove_file(paths.pairing_codes());
        return Ok(());
    }
    paths::write_private_json(&paths.pairing_codes(), pending)
}

/// A new single-use code, valid for `ttl_ms`; only its slow hash is stored. The oldest pending codes go past five.
pub fn mint_pairing_code(paths: &Paths, ttl_ms: u64, receipt: Option<&str>) -> std::io::Result<String> {
    let _writes = pairing_writes(paths);
    let now = now_ms();
    let code: String = random_bytes::<CODE_LENGTH>().iter().map(|b| CROCKFORD[(b & 31) as usize] as char).collect();
    let mut pending = read_pending(paths, now);
    pending.codes.push(PendingCode { key: pairing_code_key(&code), expires_at: now + ttl_ms, receipt: receipt.map(str::to_string) });
    let skip = pending.codes.len().saturating_sub(MAX_PENDING_CODES);
    let codes = pending.codes.split_off(skip);
    write_pending(paths, &PendingCodes { codes, failures: 0 })?;
    Ok(code)
}

pub fn pending_code_keys(paths: &Paths) -> Vec<String> {
    read_pending(paths, now_ms()).codes.into_iter().map(|entry| entry.key).collect()
}

/// Uses up a code an extension proved; the failure count starts over. Returns its receipt.
pub fn consume_pairing_code(paths: &Paths, key: &str) -> Option<String> {
    let _writes = pairing_writes(paths);
    let pending = read_pending(paths, now_ms());
    let receipt = pending.codes.iter().find(|entry| entry.key == key).and_then(|entry| entry.receipt.clone());
    let codes = pending.codes.into_iter().filter(|entry| entry.key != key).collect();
    let _ = write_pending(paths, &PendingCodes { codes, failures: 0 });
    receipt
}

/// Counts a wrong code; at the limit every pending code is thrown away. Returns whether that happened.
pub fn record_pairing_failure(paths: &Paths) -> bool {
    let _writes = pairing_writes(paths);
    let pending = read_pending(paths, now_ms());
    let failures = pending.failures + 1;
    let exhausted = failures >= MAX_PAIRING_FAILURES;
    let had = !pending.codes.is_empty();
    let next = if exhausted { PendingCodes::default() } else { PendingCodes { codes: pending.codes, failures } };
    let _ = write_pending(paths, &next);
    exhausted && had
}

/// Writes a fresh code into an unpacked extension (relay-pairing.json), which exchanges it once for its token.
pub fn write_extension_pairing(extension_dir: &Path, code: &str, port: Option<u16>) -> std::io::Result<()> {
    let mut value = serde_json::json!({ "code": code });
    if let Some(port) = port {
        value["port"] = port.into();
    }
    paths::write_private_json(&extension_dir.join("relay-pairing.json"), &value)
}

// ---- tokens ---------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserPairing {
    pub token: String,
    pub paired_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

fn valid_token(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Paired browsers by profile key.
pub fn read_browser_pairings(paths: &Paths) -> BTreeMap<String, BrowserPairing> {
    let raw: BTreeMap<String, serde_json::Value> = paths::read_json(&paths.browser_tokens()).unwrap_or_default();
    raw.into_iter()
        .filter_map(|(key, value)| serde_json::from_value::<BrowserPairing>(value).ok().filter(|p| valid_token(&p.token)).map(|p| (key, p)))
        .collect()
}

fn write_browser_pairings(paths: &Paths, pairings: &BTreeMap<String, BrowserPairing>) -> std::io::Result<()> {
    paths::write_private_json(&paths.browser_tokens(), pairings)
}

pub fn browser_token(paths: &Paths, key: &str) -> Option<String> {
    read_browser_pairings(paths).remove(key).map(|p| p.token)
}

pub fn new_browser_token() -> String {
    b64url(&random_bytes::<32>())
}

/// A token for the browser with this profile key (the given one, or a new one), replacing any it had.
pub fn issue_browser_token(paths: &Paths, key: &str, token: Option<String>, receipt: Option<String>) -> std::io::Result<String> {
    let _writes = pairing_writes(paths);
    let token = token.unwrap_or_else(new_browser_token);
    let mut pairings = read_browser_pairings(paths);
    pairings.insert(key.to_string(), BrowserPairing { token: token.clone(), paired_at: now_ms(), receipt, last_seen: None, id: None, name: None });
    write_browser_pairings(paths, &pairings)?;
    Ok(token)
}

pub fn touch_browser_pairing(paths: &Paths, key: &str, id: &str, name: &str) {
    let _writes = pairing_writes(paths);
    let mut pairings = read_browser_pairings(paths);
    if let Some(entry) = pairings.get_mut(key) {
        entry.last_seen = Some(now_ms());
        entry.id = Some(id.to_string());
        entry.name = Some(name.to_string());
        let _ = write_browser_pairings(paths, &pairings);
    }
}

/// Deletes a browser's token; true when it had one.
pub fn revoke_browser_token(paths: &Paths, key: &str) -> std::io::Result<bool> {
    let _writes = pairing_writes(paths);
    let mut pairings = read_browser_pairings(paths);
    if pairings.remove(key).is_none() {
        return Ok(false);
    }
    write_browser_pairings(paths, &pairings)?;
    Ok(true)
}

// ---- post-handshake frame AEAD (AES-256-GCM) ------------------------------------------------------------------

fn frame_nonce(dir: u8, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3] = dir;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn frame_aad(dir: u8, seq: u64) -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[0] = FRAME_VERSION;
    aad[1] = dir;
    aad[2..10].copy_from_slice(&seq.to_be_bytes());
    aad
}

/// Encrypts outbound WebSocket frames with AES-256-GCM and a strictly monotonic sequence number.
/// Wire format: `[0x01][seq: u64 BE][ciphertext || 16-byte GCM tag]`.
pub struct FrameTx {
    cipher: Aes256Gcm,
    dir: u8,
    seq: u64,
}

impl FrameTx {
    fn new(key: [u8; 32], dir: u8) -> Self {
        use aes_gcm::KeyInit;
        Self { cipher: Aes256Gcm::new(&key.into()), dir, seq: 0 }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.seq >= MAX_FRAME_SEQ {
            return Err("frame sequence exhausted");
        }
        let seq = self.seq;
        let nonce: Nonce<_> = frame_nonce(self.dir, seq).into();
        let aad = frame_aad(self.dir, seq);
        let ciphertext = self
            .cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "frame encryption failed")?;
        self.seq += 1;
        let mut out = Vec::with_capacity(1 + 8 + ciphertext.len());
        out.push(FRAME_VERSION);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }
}

/// Decrypts inbound WebSocket frames, rejecting replays, reordering, unknown versions, and tampered tags.
pub struct FrameRx {
    cipher: Aes256Gcm,
    dir: u8,
    seq: u64,
}

impl FrameRx {
    fn new(key: [u8; 32], dir: u8) -> Self {
        use aes_gcm::KeyInit;
        Self { cipher: Aes256Gcm::new(&key.into()), dir, seq: 0 }
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
        if frame.len() < 1 + 8 + 16 {
            return Err("encrypted frame truncated");
        }
        if frame[0] != FRAME_VERSION {
            return Err("unsupported encrypted frame version");
        }
        let seq = u64::from_be_bytes(frame[1..9].try_into().unwrap());
        if seq != self.seq {
            return Err("encrypted frame sequence mismatch");
        }
        let nonce: Nonce<_> = frame_nonce(self.dir, seq).into();
        let aad = frame_aad(self.dir, seq);
        let plaintext = self
            .cipher
            .decrypt(&nonce, Payload { msg: &frame[9..], aad: &aad })
            .map_err(|_| "encrypted frame authentication failed")?;
        self.seq += 1;
        Ok(plaintext)
    }
}

fn aead_keys(token: &str, port: u16, extension_nonce: &str, relay_nonce: &str) -> ([u8; 32], [u8; 32]) {
    let ep = endpoint(port);
    let relay_to_ext = hmac(token.as_bytes(), &[format!("{CONTEXT}|aead|relay-to-extension|{ep}|{extension_nonce}|{relay_nonce}").as_bytes()]);
    let ext_to_relay = hmac(token.as_bytes(), &[format!("{CONTEXT}|aead|extension-to-relay|{ep}|{extension_nonce}|{relay_nonce}").as_bytes()]);
    (relay_to_ext, ext_to_relay)
}

/// Derives the relay's directional AES-256-GCM ciphers `(tx: relay->ext, rx: ext->relay)` for one connection.
pub fn frame_ciphers(token: &str, port: u16, extension_nonce: &str, relay_nonce: &str) -> (FrameTx, FrameRx) {
    let (relay_to_ext, ext_to_relay) = aead_keys(token, port, extension_nonce, relay_nonce);
    (FrameTx::new(relay_to_ext, DIR_RELAY_TO_EXT), FrameRx::new(ext_to_relay, DIR_EXT_TO_RELAY))
}

/// Derives the extension's directional AES-256-GCM ciphers `(tx: ext->relay, rx: relay->ext)` (for tests).
#[cfg(test)]
pub fn extension_frame_ciphers(token: &str, port: u16, extension_nonce: &str, relay_nonce: &str) -> (FrameTx, FrameRx) {
    let (relay_to_ext, ext_to_relay) = aead_keys(token, port, extension_nonce, relay_nonce);
    (FrameTx::new(ext_to_relay, DIR_EXT_TO_RELAY), FrameRx::new(relay_to_ext, DIR_RELAY_TO_EXT))
}

// ---- the handshake --------------------------------------------------------------------------------------------

fn endpoint(port: u16) -> String {
    format!("127.0.0.1:{port}/extension")
}

/// HMAC(token, context | role | endpoint | peer nonce | own nonce)
pub fn pairing_proof(token: &str, role: &str, port: u16, own_nonce: &str, peer_nonce: &str) -> String {
    let message = format!("{CONTEXT}|{role}|{}|{peer_nonce}|{own_nonce}", endpoint(port));
    b64url(&hmac(token.as_bytes(), &[message.as_bytes()]))
}

pub struct EcdhExchange {
    pub public_key: String,
    pub secret: [u8; 32],
}

/// The relay's half of an ephemeral P-256 exchange with the extension's public key (uncompressed, base64url).
pub fn ecdh_exchange(peer_public_key: &str) -> Option<EcdhExchange> {
    let peer = from_b64url(peer_public_key)?;
    if peer.len() != 65 || peer[0] != 4 {
        return None;
    }
    let peer = p256::PublicKey::from_sec1_bytes(&peer).ok()?;
    let secret = loop {
        if let Ok(key) = p256::SecretKey::from_slice(&random_bytes::<32>()) {
            break key;
        }
    };
    let public_key = b64url(secret.public_key().to_encoded_point(false).as_bytes());
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    Some(EcdhExchange { public_key, secret: (*shared.raw_secret_bytes()).into() })
}

#[derive(Debug, Clone)]
pub struct Transcript {
    pub port: u16,
    pub extension_nonce: String,
    pub relay_nonce: String,
    pub extension_key: String,
    pub relay_key: String,
}

/// HMAC keyed by the code's key material over the ECDH secret and everything both sides sent.
pub fn pairing_session_key(material: &str, secret: &[u8], transcript: &Transcript) -> [u8; 32] {
    let text = format!(
        "{CONTEXT}|session|{}|{}|{}|{}|{}|",
        endpoint(transcript.port),
        transcript.extension_nonce,
        transcript.relay_nonce,
        transcript.extension_key,
        transcript.relay_key
    );
    hmac(material.as_bytes(), &[text.as_bytes(), secret])
}

pub fn session_proof(session_key: &[u8], role: &str) -> String {
    b64url(&hmac(session_key, &[format!("{CONTEXT}|proof|{role}").as_bytes()]))
}

/// A token masked for the extension: its 32 bytes XOR HMAC(session key, "wrap").
pub fn wrap_token(session_key: &[u8], token: &str) -> String {
    let mask = hmac(session_key, &[format!("{CONTEXT}|wrap").as_bytes()]);
    let bytes = from_b64url(token).unwrap_or_default();
    b64url(&bytes.iter().zip(mask.iter()).map(|(b, m)| b ^ m).collect::<Vec<_>>())
}

pub fn unwrap_token(session_key: &[u8], wrapped: &str) -> Option<String> {
    let bytes = from_b64url(wrapped).filter(|b| b.len() == 32)?;
    let mask = hmac(session_key, &[format!("{CONTEXT}|wrap").as_bytes()]);
    Some(b64url(&bytes.iter().zip(mask.iter()).map(|(b, m)| b ^ m).collect::<Vec<_>>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths() -> Paths {
        Paths::rooted(std::env::temp_dir().join(format!("browse-relay-pairing-{}", crate::util::random_hex(6))))
    }

    #[test]
    fn codes_normalize_and_format() {
        assert_eq!(normalize_pairing_code("abcd-efgh").as_deref(), Some("ABCDEFGH"));
        assert_eq!(normalize_pairing_code("oiL1 2345").as_deref(), Some("01112345"));
        assert_eq!(normalize_pairing_code("ABCDEFGU"), None);
        assert_eq!(format_pairing_code("ABCDEFGH"), "ABCD-EFGH");
    }

    #[test]
    fn minted_codes_are_single_use() {
        let paths = temp_paths();
        let code = mint_pairing_code(&paths, PAIRING_CODE_TTL_MS, Some("r1")).unwrap();
        let key = pairing_code_key(&code);
        assert_eq!(pending_code_keys(&paths), vec![key.clone()]);
        assert_eq!(consume_pairing_code(&paths, &key).as_deref(), Some("r1"));
        assert!(pending_code_keys(&paths).is_empty());
        let _ = std::fs::remove_dir_all(&paths.data);
    }

    #[test]
    fn wrong_codes_exhaust_pending() {
        let paths = temp_paths();
        mint_pairing_code(&paths, PAIRING_CODE_TTL_MS, None).unwrap();
        for _ in 0..4 {
            assert!(!record_pairing_failure(&paths));
        }
        assert!(record_pairing_failure(&paths));
        assert!(pending_code_keys(&paths).is_empty());
        let _ = std::fs::remove_dir_all(&paths.data);
    }

    #[test]
    fn wrap_round_trips() {
        let key = [7u8; 32];
        let token = new_browser_token();
        assert_eq!(unwrap_token(&key, &wrap_token(&key, &token)), Some(token));
    }

    /// The relay records the first browser (last seen, id, name) while another browser's token is being issued.
    /// Both changes read and write the whole pairings file, so one must not write back a map missing the other's.
    #[test]
    fn pairing_two_browsers_at_once_keeps_both_tokens() {
        let paths = temp_paths();
        let first = issue_browser_token(&paths, "first", None, None).unwrap();
        let recording = {
            let paths = paths.clone();
            std::thread::spawn(move || {
                for _ in 0..300 {
                    touch_browser_pairing(&paths, "first", "chrome", "Chrome");
                }
            })
        };
        let mut second = Vec::new();
        for n in 0..20 {
            let key = format!("second-{n}");
            second.push((key.clone(), issue_browser_token(&paths, &key, None, None).unwrap()));
        }
        recording.join().unwrap();
        let pairings = read_browser_pairings(&paths);
        assert_eq!(pairings.get("first").map(|p| p.token.as_str()), Some(first.as_str()));
        for (key, token) in second {
            assert_eq!(pairings.get(&key).map(|p| p.token.as_str()), Some(token.as_str()), "{key} was lost");
        }
        let _ = std::fs::remove_dir_all(&paths.data);
    }

    #[test]
    fn frame_cipher_round_trips_and_rejects_tamper_replay_and_direction_swap() {
        let token = new_browser_token();
        let (mut relay_tx, mut relay_rx) = frame_ciphers(&token, 19988, "ext-nonce-12345678901234", "rel-nonce-12345678901234");
        let (mut ext_tx, mut ext_rx) = extension_frame_ciphers(&token, 19988, "ext-nonce-12345678901234", "rel-nonce-12345678901234");

        let f0 = relay_tx.encrypt(br#"{"id":1,"method":"ping"}"#).unwrap();
        let f1 = relay_tx.encrypt(br#"{"id":2,"method":"tabs.create"}"#).unwrap();
        assert_eq!(ext_rx.decrypt(&f0).unwrap(), br#"{"id":1,"method":"ping"}"#);
        // Replaying frame 0 fails sequence check.
        assert!(ext_rx.decrypt(&f0).is_err());
        // Tampering with ciphertext fails GCM tag verification.
        let mut tampered = f1.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(ext_rx.decrypt(&tampered).is_err());
        // Valid frame 1 still decrypts because failed decrypt did not advance recv seq.
        assert_eq!(ext_rx.decrypt(&f1).unwrap(), br#"{"id":2,"method":"tabs.create"}"#);

        // Direction separation: an extension-bound frame cannot be replayed back into relay_rx.
        let e0 = ext_tx.encrypt(br#"{"method":"ready"}"#).unwrap();
        assert!(ext_rx.decrypt(&e0).is_err());
        assert_eq!(relay_rx.decrypt(&e0).unwrap(), br#"{"method":"ready"}"#);
    }
}

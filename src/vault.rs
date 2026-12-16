//! What the signer keeps on disk: one JSON file in the data volume.
//!
//! Every account nsec is sealed with XChaCha20-Poly1305 under a key derived
//! from the admin password (Argon2id). The key lives in memory only while the
//! signer is unlocked; after a restart nothing can be signed until someone
//! logs in to the GUI. The account's pubkey is the seal's associated data, so
//! a sealed nsec cannot be swapped onto another account.
//!
//! Apps (NIP-46 clients) are kept per account: a client key paired with one
//! account gets nothing from another unless it pairs there too.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use nostr::prelude::{Keys, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The plaintext sealed as `check`: a wrong password fails to open it.
const CHECK_PLAIN: &[u8] = b"fips-signer vault v1";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// Signs and decrypts anything without asking.
    Full,
    /// Signs most kinds; asks for the ones that change who you are
    /// (profile, follows, deletions, relay lists).
    Medium,
    /// Asks for every signature, encryption and decryption.
    Ask,
}

impl Trust {
    pub fn parse(s: &str) -> Option<Trust> {
        match s {
            "full" => Some(Trust::Full),
            "medium" => Some(Trust::Medium),
            "ask" => Some(Trust::Ask),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Trust::Full => "full",
            Trust::Medium => "medium",
            Trust::Ask => "ask",
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Kdf {
    salt: String,
    m_kib: u32,
    t: u32,
    p: u32,
}

#[derive(Serialize, Deserialize, Clone)]
struct Sealed {
    nonce: String,
    ct: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Account {
    /// Hex pubkey.
    pub pubkey: String,
    pub label: String,
    nsec: Sealed,
    /// The pairing secret in this account's current link. One use: it
    /// changes when an app pairs with it.
    pub secret: String,
    pub created: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct App {
    /// Hex pubkey of the account it is paired with.
    pub account: String,
    /// Hex pubkey of the client's NIP-46 key.
    pub client: String,
    pub name: String,
    pub trust: Trust,
    pub created: u64,
    pub last_used: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct VaultFile {
    version: u32,
    kdf: Kdf,
    check: Sealed,
    accounts: Vec<Account>,
    apps: Vec<App>,
}

/// A password check against the vault's sealed check value.
pub struct Unlocker {
    kdf: Kdf,
    check: Sealed,
}

impl Unlocker {
    /// The vault key when `password` is right.
    pub fn open(&self, password: &str) -> Option<Zeroizing<[u8; 32]>> {
        let key = derive(password, &self.kdf).ok()?;
        match open(&key, &self.check, b"check") {
            Ok(p) if p.as_slice() == CHECK_PLAIN => Some(key),
            _ => None,
        }
    }
}

pub struct Vault {
    path: PathBuf,
    file: VaultFile,
    key: Option<Zeroizing<[u8; 32]>>,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("os random");
    b
}

pub fn new_secret() -> String {
    hex::encode(random_bytes::<16>())
}

impl Vault {
    pub fn path_in(dir: &Path) -> PathBuf {
        dir.join("vault.json")
    }

    pub fn exists(dir: &Path) -> bool {
        Self::path_in(dir).exists()
    }

    /// A new, empty vault sealed under `password`, unlocked.
    pub fn create(dir: &Path, password: &str) -> Result<Vault> {
        let path = Self::path_in(dir);
        if path.exists() {
            bail!("a vault already exists");
        }
        let kdf = Kdf { salt: B64.encode(random_bytes::<16>()), m_kib: 64 * 1024, t: 3, p: 1 };
        let key = derive(password, &kdf)?;
        let check = seal(&key, CHECK_PLAIN, b"check")?;
        let v = Vault { path, file: VaultFile { version: 1, kdf, check, accounts: Vec::new(), apps: Vec::new() }, key: Some(key) };
        v.save()?;
        Ok(v)
    }

    /// Reads the vault, locked.
    pub fn load(dir: &Path) -> Result<Vault> {
        let path = Self::path_in(dir);
        let raw = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let file: VaultFile = serde_json::from_slice(&raw).context("vault.json")?;
        if file.version != 1 {
            bail!("vault version {} is not supported", file.version);
        }
        Ok(Vault { path, file, key: None })
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    /// True when `password` opens the vault. Unlocks it if it was locked.
    pub fn unlock(&mut self, password: &str) -> bool {
        match self.unlocker().open(password) {
            Some(key) => {
                self.accept(key);
                true
            }
            None => false,
        }
    }

    /// What checking a password needs, so the slow key derivation runs
    /// without holding the vault (the door reads it on every request).
    pub fn unlocker(&self) -> Unlocker {
        Unlocker { kdf: self.file.kdf.clone(), check: self.file.check.clone() }
    }

    /// Takes a key an `Unlocker` opened. A vault already unlocked keeps its key.
    pub fn accept(&mut self, key: Zeroizing<[u8; 32]>) {
        if self.key.is_none() {
            self.key = Some(key);
        }
    }

    pub fn lock(&mut self) {
        self.key = None;
    }

    // MARK: accounts

    pub fn accounts(&self) -> &[Account] {
        &self.file.accounts
    }

    pub fn account(&self, pubkey: &str) -> Option<&Account> {
        self.file.accounts.iter().find(|a| a.pubkey == pubkey)
    }

    pub fn has_account(&self, pubkey: &str) -> bool {
        self.account(pubkey).is_some()
    }

    /// Adds an account from an nsec (or hex secret), or a new key when
    /// `secret` is empty. `refuse` is the node's pubkey: the mesh key and an
    /// account key are never the same key. Returns the account's pubkey.
    pub fn add_account(&mut self, label: &str, secret: &str, refuse: Option<&str>) -> Result<String> {
        let key = self.key.as_ref().ok_or_else(|| anyhow!("the signer is locked"))?;
        let keys = if secret.trim().is_empty() {
            Keys::generate()
        } else {
            Keys::new(SecretKey::parse(secret.trim()).map_err(|_| anyhow!("that is not an nsec or a hex secret key"))?)
        };
        let pubkey = keys.public_key().to_hex();
        if refuse == Some(pubkey.as_str()) {
            bail!("that key is this signer's mesh node key; an account must use its own key");
        }
        if self.has_account(&pubkey) {
            bail!("that account is already here");
        }
        let sk = Zeroizing::new(keys.secret_key().to_secret_bytes());
        let nsec = seal(key, sk.as_slice(), pubkey.as_bytes())?;
        let label = clean_label(label, &pubkey);
        self.file.accounts.push(Account { pubkey: pubkey.clone(), label, nsec, secret: new_secret(), created: now() });
        self.save()?;
        Ok(pubkey)
    }

    pub fn remove_account(&mut self, pubkey: &str) -> Result<()> {
        let before = self.file.accounts.len();
        self.file.accounts.retain(|a| a.pubkey != pubkey);
        if self.file.accounts.len() == before {
            bail!("no such account");
        }
        self.file.apps.retain(|a| a.account != pubkey);
        self.save()
    }

    pub fn rename_account(&mut self, pubkey: &str, label: &str) -> Result<()> {
        let a = self.file.accounts.iter_mut().find(|a| a.pubkey == pubkey).ok_or_else(|| anyhow!("no such account"))?;
        a.label = clean_label(label, pubkey);
        self.save()
    }

    /// A new pairing secret for the account's link; the old link stops working.
    pub fn rotate_secret(&mut self, pubkey: &str) -> Result<()> {
        let a = self.file.accounts.iter_mut().find(|a| a.pubkey == pubkey).ok_or_else(|| anyhow!("no such account"))?;
        a.secret = new_secret();
        self.save()
    }

    /// The account's keys, opened for one use. None when locked or unknown.
    pub fn keys(&self, pubkey: &str) -> Option<Keys> {
        let key = self.key.as_ref()?;
        let a = self.account(pubkey)?;
        let sk = open(key, &a.nsec, a.pubkey.as_bytes()).ok()?;
        let keys = Keys::new(SecretKey::from_slice(&sk).ok()?);
        // The sealed key must be the account's key.
        (keys.public_key().to_hex() == a.pubkey).then_some(keys)
    }

    /// The account's nsec, for the GUI's one-time export.
    pub fn export_nsec(&self, pubkey: &str) -> Option<String> {
        use nostr::nips::nip19::ToBech32;
        self.keys(pubkey)?.secret_key().to_bech32().ok()
    }

    // MARK: apps

    pub fn apps(&self) -> &[App] {
        &self.file.apps
    }

    pub fn app(&self, account: &str, client: &str) -> Option<&App> {
        self.file.apps.iter().find(|a| a.account == account && a.client == client)
    }

    /// Pairs `client` with `account` when `secret` is the account's current
    /// link secret (compared in constant time). The secret then changes.
    pub fn pair(&mut self, account: &str, client: &str, secret: &str) -> Result<()> {
        use subtle::ConstantTimeEq;
        let a = self.file.accounts.iter_mut().find(|a| a.pubkey == account).ok_or_else(|| anyhow!("no such account"))?;
        if secret.is_empty() || !bool::from(a.secret.as_bytes().ct_eq(secret.as_bytes())) {
            bail!("pairing secret missing or already used");
        }
        a.secret = new_secret();
        let short = &client[..8.min(client.len())];
        self.file.apps.push(App {
            account: account.to_string(),
            client: client.to_string(),
            name: format!("App {short}"),
            trust: Trust::Medium,
            created: now(),
            last_used: now(),
        });
        self.save()
    }

    pub fn update_app(&mut self, account: &str, client: &str, name: &str, trust: Trust) -> Result<()> {
        let app = self.file.apps.iter_mut().find(|a| a.account == account && a.client == client).ok_or_else(|| anyhow!("no such app"))?;
        let name: String = name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
        if !name.is_empty() {
            app.name = name;
        }
        app.trust = trust;
        self.save()
    }

    pub fn revoke_app(&mut self, account: &str, client: &str) -> Result<()> {
        let before = self.file.apps.len();
        self.file.apps.retain(|a| !(a.account == account && a.client == client));
        if self.file.apps.len() == before {
            bail!("no such app");
        }
        self.save()
    }

    /// Notes a request; saved at most once a minute per app.
    pub fn touch_app(&mut self, account: &str, client: &str) {
        let t = now();
        if let Some(app) = self.file.apps.iter_mut().find(|a| a.account == account && a.client == client)
            && t.saturating_sub(app.last_used) >= 60
        {
            app.last_used = t;
            let _ = self.save();
        }
    }

    fn save(&self) -> Result<()> {
        let json = serde_json::to_vec_pretty(&self.file)?;
        let tmp = self.path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut f = open_private(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Opens `path` for writing, readable by this user only.
pub fn open_private(path: &Path) -> Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).with_context(|| format!("write {}", path.display()))
}

fn clean_label(label: &str, pubkey: &str) -> String {
    let l: String = label.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    if l.is_empty() { format!("Account {}", &pubkey[..8]) } else { l }
}

fn derive(password: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    let salt = B64.decode(&kdf.salt).context("salt")?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|e| anyhow!("kdf params: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, out.as_mut())
        .map_err(|e| anyhow!("kdf: {e}"))?;
    Ok(out)
}

fn seal(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = random_bytes::<24>();
    let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad }).map_err(|_| anyhow!("seal"))?;
    Ok(Sealed { nonce: B64.encode(nonce), ct: B64.encode(ct) })
}

fn open(key: &[u8; 32], s: &Sealed, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = B64.decode(&s.nonce)?;
    if nonce.len() != 24 {
        bail!("nonce");
    }
    let ct = B64.decode(&s.ct)?;
    cipher.decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad }).map(Zeroizing::new).map_err(|_| anyhow!("open"))
}

/// Never print a key: only these are ever logged or shown in lists.
pub fn short(hex: &str) -> &str {
    &hex[..8.min(hex.len())]
}

#[allow(dead_code)]
pub fn parse_pubkey(s: &str) -> Option<PublicKey> {
    PublicKey::parse(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NSEC_HEX: &str = "7f7ff03d123792d6ac594bfa67bf6d0c0ab55b6b1fdb6249303fe861f1ccba9a";

    #[test]
    fn sealed_at_rest_and_locked_after_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(dir.path(), "correct horse").unwrap();
        let pk = v.add_account("Me", NSEC_HEX, None).unwrap();
        let raw = std::fs::read_to_string(Vault::path_in(dir.path())).unwrap();
        assert!(!raw.contains(NSEC_HEX), "nsec hex on disk");
        assert!(!raw.contains("nsec1"), "bech32 nsec on disk");
        assert!(v.keys(&pk).is_some());

        let mut v2 = Vault::load(dir.path()).unwrap();
        assert!(!v2.is_unlocked());
        assert!(v2.keys(&pk).is_none(), "locked vault opened a key");
        assert!(!v2.unlock("wrong"));
        assert!(!v2.is_unlocked());
        assert!(v2.unlock("correct horse"));
        assert_eq!(v2.keys(&pk).unwrap().public_key().to_hex(), pk);
    }

    #[test]
    fn sealed_nsec_is_bound_to_its_account() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(dir.path(), "pw").unwrap();
        let a = v.add_account("A", "", None).unwrap();
        let b = v.add_account("B", "", None).unwrap();
        // Move A's sealed nsec onto B: the AAD check refuses it.
        let sealed = v.file.accounts[0].nsec.clone();
        v.file.accounts[1].nsec = sealed;
        assert!(v.keys(&a).is_some());
        assert!(v.keys(&b).is_none());
    }

    #[test]
    fn node_key_cannot_be_an_account() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(dir.path(), "pw").unwrap();
        let pk = Keys::new(SecretKey::from_hex(NSEC_HEX).unwrap()).public_key().to_hex();
        assert!(v.add_account("x", NSEC_HEX, Some(&pk)).is_err());
        assert!(v.accounts().is_empty());
    }

    #[test]
    fn pairing_secret_is_one_use() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(dir.path(), "pw").unwrap();
        let a = v.add_account("A", "", None).unwrap();
        let s = v.account(&a).unwrap().secret.clone();
        assert!(v.pair(&a, "c1", "nope").is_err());
        assert!(v.pair(&a, "c1", "").is_err());
        v.pair(&a, "c1", &s).unwrap();
        assert!(v.pair(&a, "c2", &s).is_err(), "used secret paired again");
        assert!(v.app(&a, "c1").is_some());
        assert!(v.app(&a, "c2").is_none());
    }

    #[test]
    fn locked_vault_cannot_add() {
        let dir = tempfile::tempdir().unwrap();
        Vault::create(dir.path(), "pw").unwrap();
        let mut v = Vault::load(dir.path()).unwrap();
        assert!(v.add_account("A", "", None).is_err());
    }
}

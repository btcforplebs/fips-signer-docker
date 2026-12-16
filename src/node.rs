//! The signer's own FIPS node: Nostr Vault's engine (nvfips), embedded in
//! userspace. No TUN device and no NET_ADMIN: mesh packets end in the
//! engine's own TCP/IP stack, which splices the signer's mesh port to the
//! door on loopback.
//!
//! - It has its own key (`node.key` in the data volume), made here. It is
//!   never an account key, and no account key ever reaches the engine: the
//!   node only carries NIP-46 events that are already encrypted end to end.
//! - It never touches a Nostr relay (`nostr_off`): clients dial it at the
//!   UDP addresses in the pairing link.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nostr::prelude::PublicKey;
use serde_json::json;
use zeroize::Zeroizing;

pub struct Config {
    pub udp_port: u16,
    /// Empty binds every interface.
    pub udp_bind: String,
}

/// What `start` learned.
pub struct Started {
    pub npub: String,
    pub hex: String,
}

/// The engine's options: zero relays, a fixed UDP port (the link names it).
pub fn options(cfg: &Config) -> serde_json::Value {
    json!({
        "nostr_off": true,
        "udp_port": cfg.udp_port,
        "udp_port_strict": true,
        "udp_bind": cfg.udp_bind,
        // Signer traffic is tiny; the engine has no "unlimited", so a large cap.
        "max_serve_bytes": 1u64 << 40,
    })
}

fn node_key(dir: &Path) -> Result<Zeroizing<String>> {
    let path = dir.join("node.key");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let s = Zeroizing::new(s.trim().to_string());
        if s.starts_with("nsec1") {
            return Ok(s);
        }
        bail!("{} is not a node key", path.display());
    }
    let nsec = Zeroizing::new(nvfips::generate_nsec());
    use std::io::Write;
    let mut f = crate::vault::open_private(&path)?;
    f.write_all(nsec.as_bytes())?;
    f.sync_all()?;
    Ok(nsec)
}

/// The node's pubkey (hex), read from its key file (made if missing), so
/// Add Account can refuse it even when the engine failed to start.
pub fn node_pubkey(dir: &Path) -> Result<String> {
    let nsec = node_key(dir)?;
    Ok(nostr::prelude::Keys::parse(&nsec).context("node key")?.public_key().to_hex())
}

/// Starts the node and shares `door_port` as its mesh port. `accounts` are
/// the vault's account pubkeys: the node refuses to run on one of them.
pub fn start(dir: &Path, cfg: &Config, door_port: u16, accounts: &[String]) -> Result<Started> {
    let nsec = node_key(dir)?;
    let opts: nvfips::StartOptions = serde_json::from_value(options(cfg)).context("engine options")?;
    nvfips::start(&nsec, &opts).context("FIPS node did not start")?;
    drop(nsec);
    let status: serde_json::Value = serde_json::from_str(&nvfips::status_json())?;
    let npub = status["npub"].as_str().unwrap_or_default().to_string();
    let hex = PublicKey::parse(&npub).context("node npub")?.to_hex();
    if accounts.contains(&hex) {
        nvfips::stop();
        bail!("the node key is also an account key; refusing to start");
    }
    let rc = nvfips::export(door_port);
    if rc != 0 {
        nvfips::stop();
        bail!("could not share the door on the mesh ({rc})");
    }
    Ok(Started { npub, hex })
}

/// Keeps the door shared: the engine turns sharing off at its byte cap.
pub async fn keep_shared(door_port: u16) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let status: serde_json::Value = serde_json::from_str(&nvfips::status_json()).unwrap_or_default();
        if status["running"] == true && status["exported"].as_array().is_none_or(|a| a.is_empty()) {
            let rc = nvfips::export(door_port);
            tracing::warn!(rc, "door was not shared; shared it again");
        }
    }
}

/// Peers linked right now, for the GUI.
pub fn peer_count() -> usize {
    let status: serde_json::Value = serde_json::from_str(&nvfips::status_json()).unwrap_or_default();
    status["peers"].as_array().map_or(0, Vec::len)
}

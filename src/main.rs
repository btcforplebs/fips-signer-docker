//! fips-signer: one process holds the FIPS node, the NIP-46 door and the GUI.
//!
//! Environment:
//! - `SIGNER_DATA` (default `/data`): vault.json (sealed account keys, apps)
//!   and node.key (the mesh node's own key).
//! - `SIGNER_UDP_PORT` (default 4846): the node's UDP port.
//! - `SIGNER_UDP_BIND` (default every interface): IP the UDP socket binds.
//! - `SIGNER_ADVERTISE`: `host:port` list apps dial, put in pairing links.
//!   A container cannot know its host's address; without this there is no link.
//! - `SIGNER_GUI` (default `127.0.0.1:8046`): where the web GUI listens.
//! - `SIGNER_GUI_HOSTS`: extra `Host` values the GUI answers (comma list,
//!   `name:port`). Loopback names always work; others get 421.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use fips_signer::{door, link, node, state, vault};

fn env(k: &str, d: &str) -> String {
    std::env::var(k).ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| d.to_string())
}

#[tokio::main]
async fn main() -> Result<()> {
    nvfips::init_logging();
    let dir = PathBuf::from(env("SIGNER_DATA", "/data"));
    std::fs::create_dir_all(&dir).with_context(|| format!("data dir {}", dir.display()))?;
    let udp_port: u16 = env("SIGNER_UDP_PORT", "4846").parse().context("SIGNER_UDP_PORT")?;
    let udp_bind = std::env::var("SIGNER_UDP_BIND").unwrap_or_default();
    let advertise = link::parse_advertise(&std::env::var("SIGNER_ADVERTISE").unwrap_or_default(), udp_port);
    let gui: std::net::SocketAddr = env("SIGNER_GUI", "127.0.0.1:8046").parse().context("SIGNER_GUI")?;

    let vault = if vault::Vault::exists(&dir) { Some(vault::Vault::load(&dir)?) } else { None };
    let accounts: Vec<String> = vault.as_ref().map(|v| v.accounts().iter().map(|a| a.pubkey.clone()).collect()).unwrap_or_default();
    let shared = Arc::new(state::Shared::new(dir.clone(), vault));

    // The door: loopback only, reached through the node's export.
    let door_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let door_port = door_listener.local_addr()?.port();
    tokio::spawn(door::serve(door_listener, shared.clone()));

    let cfg = node::Config { udp_port, udp_bind };
    let started = tokio::task::spawn_blocking({
        let dir = dir.clone();
        move || node::start(&dir, &cfg, door_port, &accounts)
    })
    .await?;
    let node_hex = node::node_pubkey(&dir);
    {
        let mut n = shared.node.lock().unwrap_or_else(|e| e.into_inner());
        // Known even if the engine failed: Add Account refuses this key.
        if let Ok(hex) = &node_hex {
            n.hex = hex.clone();
        }
        n.udp_port = udp_port;
        n.advertise = advertise;
        match started {
            Ok(s) => {
                tracing::info!(node = %s.npub, udp_port, "signer node up, no relays");
                n.npub = s.npub;
                n.hex = s.hex;
            }
            Err(e) => {
                tracing::error!("mesh node: {e:#}");
                n.error = Some(format!("{e:#}"));
            }
        }
    }
    tokio::spawn(node::keep_shared(door_port));

    let listener = tokio::net::TcpListener::bind(gui).await.with_context(|| format!("GUI {gui}"))?;
    tracing::info!(%gui, "GUI listening");
    let hosts: Vec<String> =
        std::env::var("SIGNER_GUI_HOSTS").unwrap_or_default().split(',').map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).collect();
    let app = fips_signer::web::router(shared, hosts);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            #[cfg(unix)]
            {
                let _ = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
            }
        })
        .await?;
    nvfips::stop();
    Ok(())
}

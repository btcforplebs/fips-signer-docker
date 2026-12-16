//! A NIP-46 client that reaches the signer the way Nostr Vault does: its own
//! FIPS node with Nostr off dials the link's `fips_addr`, and the NIP-46
//! websocket runs over the mesh path (`nvfips::signer_ingress`). No relay.
//!
//!     cargo run --example mesh_client -- '<bunker link>' [connect|ping|sign <text>]...
//!
//! With `SPY=1` it subscribes to the answers of the client key in
//! `SPY_CLIENT` (hex) without proving it, and prints what it hears.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::nips::nip44;
use nostr::prelude::{Event, Keys, Kind, PublicKey, Tag, Tags, Timestamp, UnsignedEvent};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

fn query(link: &str, key: &str) -> Vec<String> {
    let q = link.split_once('?').map(|x| x.1).unwrap_or("");
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| {
            let mut out = Vec::new();
            let b = v.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' && i + 2 < b.len() {
                    out.push(u8::from_str_radix(&v[i + 1..i + 3], 16).unwrap());
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).unwrap()
        })
        .collect()
}

fn sign(keys: &Keys, kind: u16, tags: Vec<Tag>, content: String) -> Event {
    let u = UnsignedEvent::new(keys.public_key(), Timestamp::now(), Kind::from(kind), Tags::from_list(tags), content);
    let id = u.compute_id();
    let sig = keys.sign_schnorr(id.as_bytes());
    u.add_signature(sig).unwrap()
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let link = args.next().expect("bunker link");
    let steps: Vec<String> = args.collect();
    let account = link.trim_start_matches("bunker://").split('?').next().unwrap().to_string();
    let node = query(&link, "fips").pop().expect("fips=");
    let addrs = query(&link, "fips_addr");
    let secret = query(&link, "secret").pop().unwrap_or_default();

    nvfips::init_logging();
    let opts: nvfips::StartOptions = serde_json::from_value(json!({"nostr_off": true, "udp_bind": "127.0.0.1"})).unwrap();
    nvfips::start(&nvfips::generate_nsec(), &opts).expect("client node");
    let mut base = None;
    for _ in 0..20 {
        match nvfips::signer_ingress(&node, &addrs) {
            Ok(u) => {
                base = Some(u);
                break;
            }
            Err(e) => {
                eprintln!("signer_ingress: {e}, retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    let ws_url = base.expect("no route to the signer").replacen("http://", "ws://", 1);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.expect("door websocket over the mesh");
    println!("MESH door reached");

    let keys = match std::env::var("CLIENT_NSEC") {
        Ok(s) => Keys::parse(&s).unwrap(),
        Err(_) => Keys::generate(),
    };
    let signer = PublicKey::from_hex(&account).unwrap();
    let watch = std::env::var("SPY_CLIENT").unwrap_or_else(|_| keys.public_key().to_hex());
    ws.send(Message::text(json!(["REQ", "a", {"kinds": [24133], "#p": [watch], "limit": 0}]).to_string())).await.unwrap();

    if std::env::var("SPY").is_ok() {
        let until = tokio::time::Instant::now() + Duration::from_secs(std::env::var("SPY_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30));
        let mut heard = 0;
        while let Ok(Some(Ok(m))) = tokio::time::timeout_at(until, ws.next()).await {
            if let Message::Text(t) = m
                && t.as_str().starts_with("[\"EVENT\"")
            {
                heard += 1;
            }
        }
        println!("SPY heard {heard} answers");
        nvfips::stop();
        return;
    }

    for (n, step) in steps.iter().enumerate() {
        let (method, params): (&str, Vec<String>) = match step.split_once(':') {
            Some(("sign", text)) => {
                ("sign_event", vec![json!({"kind": 1, "content": text, "tags": [], "created_at": Timestamp::now().as_secs()}).to_string()])
            }
            _ if step == "connect" => ("connect", vec![account.clone(), secret.clone()]),
            _ => (step.as_str(), vec![]),
        };
        let id = format!("m{n}");
        let req = json!({"id": id, "method": method, "params": params}).to_string();
        let content = nip44::encrypt(keys.secret_key(), &signer, req, nip44::Version::V2).unwrap();
        let ev = sign(&keys, 24133, vec![Tag::public_key(signer)], content);
        ws.send(Message::text(json!(["EVENT", ev]).to_string())).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(std::env::var("WAIT_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(15));
        loop {
            let Ok(Some(Ok(Message::Text(t)))) = tokio::time::timeout_at(deadline, ws.next()).await else {
                println!("{method}: no answer");
                break;
            };
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            if v[0] == "OK" && v[2] == false {
                println!("{method}: refused {}", v[3]);
                break;
            }
            if v[0] != "EVENT" {
                continue;
            }
            let ev: Event = serde_json::from_value(v[2].clone()).unwrap();
            ev.verify().unwrap();
            let r: Value = serde_json::from_str(&nip44::decrypt(keys.secret_key(), &ev.pubkey, &ev.content).unwrap()).unwrap();
            if r["id"] != id.as_str() {
                continue;
            }
            println!(
                "{method}: {}",
                if r["error"].is_string() { format!("error {}", r["error"]) } else { r["result"].as_str().unwrap_or("").chars().take(140).collect() }
            );
            break;
        }
    }
    println!("CLIENT {}", keys.public_key().to_hex());
    nvfips::stop();
}

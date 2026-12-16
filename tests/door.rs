//! The door end to end on loopback (no mesh): pairing, per-app policy,
//! approvals, and the rule that answers go only to a connection that proved
//! its client.

use std::sync::Arc;
use std::time::Duration;

use fips_signer::nip46::{KIND_NOSTR_CONNECT, Request};
use fips_signer::state::Shared;
use fips_signer::vault::{Trust, Vault};
use futures_util::{SinkExt, StreamExt};
use nostr::nips::nip44;
use nostr::prelude::{Event, Keys, Kind, Tag, Tags, Timestamp, UnsignedEvent};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct Rig {
    _dir: tempfile::TempDir,
    shared: Arc<Shared>,
    port: u16,
    a1: String,
    a2: String,
}

async fn rig() -> Rig {
    rig_with(Duration::from_secs(30)).await
}

async fn rig_with(untrusted_life: Duration) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), "password-long").unwrap();
    let a1 = v.add_account("One", "", None).unwrap();
    let a2 = v.add_account("Two", "", None).unwrap();
    let mut shared = Shared::new(dir.path().to_path_buf(), Some(v));
    shared.door.untrusted_life = untrusted_life;
    let shared = Arc::new(shared);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(fips_signer::door::serve(l, shared.clone()));
    Rig { _dir: dir, shared, port, a1, a2 }
}

impl Rig {
    fn secret(&self, account: &str) -> String {
        self.shared.vault().as_ref().unwrap().account(account).unwrap().secret.clone()
    }
    async fn ws(&self) -> Ws {
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}", self.port)).await.unwrap().0
    }
}

fn request(client: &Keys, account: &str, method: &str, params: &[&str], id: &str) -> Event {
    let req = Request { id: id.into(), method: method.into(), params: params.iter().map(|s| s.to_string()).collect() };
    let pk = nostr::prelude::PublicKey::from_hex(account).unwrap();
    let content = nip44::encrypt(client.secret_key(), &pk, serde_json::to_string(&req).unwrap(), nip44::Version::V2).unwrap();
    signed(client, KIND_NOSTR_CONNECT, vec![Tag::public_key(pk)], content)
}

fn signed(keys: &Keys, kind: u16, tags: Vec<Tag>, content: String) -> Event {
    let u = UnsignedEvent::new(keys.public_key(), Timestamp::now(), Kind::from(kind), Tags::from_list(tags), content);
    let id = u.compute_id();
    let sig = keys.sign_schnorr(id.as_bytes());
    u.add_signature(sig).unwrap()
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::text(v.to_string())).await.unwrap();
}

async fn sub(ws: &mut Ws, client: &Keys) {
    send(ws, json!(["REQ", "s", {"kinds": [24133], "#p": [client.public_key().to_hex()], "limit": 0}])).await;
    let m = next(ws, 2000).await.expect("EOSE");
    assert_eq!(m[0], "EOSE");
}

async fn next(ws: &mut Ws, ms: u64) -> Option<Value> {
    loop {
        match tokio::time::timeout(Duration::from_millis(ms), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => return serde_json::from_str(t.as_str()).ok(),
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

/// Publishes `ev` and returns (OK frame, decrypted answer if one came).
async fn call(ws: &mut Ws, client: &Keys, account: &str, ev: Event) -> (Value, Option<Value>) {
    send(ws, json!(["EVENT", ev])).await;
    let mut ok = Value::Null;
    let mut answer = None;
    for _ in 0..3 {
        let Some(m) = next(ws, 1500).await else { break };
        match m[0].as_str() {
            Some("OK") => ok = m,
            Some("EVENT") => {
                let ev: Event = serde_json::from_value(m[2].clone()).unwrap();
                ev.verify().unwrap();
                let pk = nostr::prelude::PublicKey::from_hex(account).unwrap();
                assert_eq!(ev.pubkey, pk, "answer not from the account");
                let plain = nip44::decrypt(client.secret_key(), &pk, &ev.content).unwrap();
                answer = Some(serde_json::from_str(&plain).unwrap());
                break;
            }
            _ => {}
        }
    }
    (ok, answer)
}

#[tokio::test]
async fn pair_sign_and_only_the_prover_hears() {
    let r = rig().await;
    let app = Keys::generate();
    let mut ws = r.ws().await;
    let mut spy = r.ws().await;
    sub(&mut ws, &app).await;
    // The spy subscribes to the same client's answers but never proves it.
    sub(&mut spy, &app).await;

    let (ok, ans) = call(&mut ws, &app, &r.a1, request(&app, &r.a1, "connect", &[&r.a1, &r.secret(&r.a1)], "c1")).await;
    assert_eq!(ok[2], true, "{ok}");
    assert_eq!(ans.unwrap()["result"], "ack");

    let (_, ans) = call(&mut ws, &app, &r.a1, request(&app, &r.a1, "get_public_key", &[], "g1")).await;
    assert_eq!(ans.unwrap()["result"], r.a1);

    let tmpl = json!({"kind": 1, "content": "hello mesh", "tags": [], "created_at": Timestamp::now().as_secs()}).to_string();
    let (_, ans) = call(&mut ws, &app, &r.a1, request(&app, &r.a1, "sign_event", &[&tmpl], "s1")).await;
    let signed: Event = serde_json::from_str(ans.unwrap()["result"].as_str().unwrap()).unwrap();
    signed.verify().unwrap();
    assert_eq!(signed.pubkey.to_hex(), r.a1);

    // Three answers went out; the spy heard none of them.
    assert!(next(&mut spy, 500).await.is_none(), "spy got an answer");
}

#[tokio::test]
async fn refusals() {
    let r = rig().await;
    let app = Keys::generate();
    let mut ws = r.ws().await;
    sub(&mut ws, &app).await;

    // Not a NIP-46 event: the door is not a relay.
    let note = signed(&app, 1, vec![], "hi".into());
    let (ok, _) = call(&mut ws, &app, &r.a1, note).await;
    assert_eq!(ok[2], false);
    assert!(ok[3].as_str().unwrap().starts_with("blocked"));

    // Unpaired app: answered with an error, never signed.
    let (ok, ans) = call(&mut ws, &app, &r.a1, request(&app, &r.a1, "get_public_key", &[], "u1")).await;
    assert_eq!(ok[2], true);
    assert!(ans.unwrap()["error"].as_str().unwrap().starts_with("unauthorized"));

    // Wrong secret.
    let (_, ans) = call(&mut ws, &app, &r.a1, request(&app, &r.a1, "connect", &[&r.a1, "nope"], "c0")).await;
    assert!(ans.unwrap()["error"].as_str().unwrap().starts_with("unauthorized"));

    // A replayed request is refused before it reaches the signer.
    let ev = request(&app, &r.a1, "connect", &[&r.a1, &r.secret(&r.a1)], "c1");
    let (ok, _) = call(&mut ws, &app, &r.a1, ev.clone()).await;
    assert_eq!(ok[2], true);
    let (ok, ans) = call(&mut ws, &app, &r.a1, ev).await;
    assert_eq!(ok[2], false);
    assert!(ok[3].as_str().unwrap().starts_with("duplicate"));
    assert!(ans.is_none());

    // Not for an account here.
    let stranger = Keys::generate().public_key().to_hex();
    let (ok, _) = call(&mut ws, &app, &stranger, request(&app, &stranger, "ping", &[], "p1")).await;
    assert_eq!(ok[2], false);

    // Locked: refused at the door, nothing decrypted.
    r.shared.lock();
    let (ok, ans) = call(&mut ws, &app, &r.a1, request(&app, &r.a1, "ping", &[], "p2")).await;
    assert_eq!(ok[2], false);
    assert!(ok[3].as_str().unwrap().starts_with("restricted"));
    assert!(ans.is_none());
}

#[tokio::test]
async fn two_accounts_two_apps_and_approvals() {
    let r = rig().await;
    let apps = [Keys::generate(), Keys::generate()];
    let accounts = [r.a1.clone(), r.a2.clone()];
    let mut conns = Vec::new();
    for app in &apps {
        let mut ws = r.ws().await;
        sub(&mut ws, app).await;
        conns.push(ws);
    }
    for (i, app) in apps.iter().enumerate() {
        for acct in &accounts {
            let (_, ans) = call(&mut conns[i], app, acct, request(app, acct, "connect", &[acct, &r.secret(acct)], &format!("c{i}"))).await;
            assert_eq!(ans.unwrap()["result"], "ack");
            let (_, ans) = call(&mut conns[i], app, acct, request(app, acct, "get_public_key", &[], &format!("g{i}"))).await;
            assert_eq!(&ans.unwrap()["result"], acct.as_str(), "app {i} got the wrong account");
        }
    }
    assert_eq!(r.shared.vault().as_ref().unwrap().apps().len(), 4);

    // App 0 on account 1 asks every time: no answer until a person decides.
    r.shared.vault().as_mut().unwrap().update_app(&r.a1, &apps[0].public_key().to_hex(), "Phone", Trust::Ask).unwrap();
    let tmpl = json!({"kind": 1, "content": "needs a yes"}).to_string();
    let (ok, ans) = call(&mut conns[0], &apps[0], &r.a1, request(&apps[0], &r.a1, "sign_event", &[&tmpl], "w1")).await;
    assert_eq!(ok[2], true);
    assert!(ans.is_none(), "signed without approval");
    let pending = r.shared.pending_list();
    assert_eq!(pending.len(), 1);
    // The same app on account 2 is still Medium: signs at once.
    let (_, ans) = call(&mut conns[0], &apps[0], &r.a2, request(&apps[0], &r.a2, "sign_event", &[&tmpl], "w2")).await;
    assert!(ans.unwrap()["result"].as_str().unwrap().contains("needs a yes"));

    assert!(r.shared.approve(&pending[0].0));
    let m = next(&mut conns[0], 2000).await.expect("approved answer");
    assert_eq!(m[0], "EVENT");
    // App 1 is on its own connection and never proved app 0.
    assert!(next(&mut conns[1], 300).await.is_none());

    // Medium asks for a profile change; deny sends an error back.
    let profile = json!({"kind": 0, "content": "{}"}).to_string();
    let (_, ans) = call(&mut conns[1], &apps[1], &r.a2, request(&apps[1], &r.a2, "sign_event", &[&profile], "k0")).await;
    assert!(ans.is_none());
    let id = r.shared.pending_list().into_iter().find(|p| p.1 == r.a2).unwrap().0;
    assert!(r.shared.deny(&id));
    let m = next(&mut conns[1], 2000).await.expect("denied answer");
    assert_eq!(m[0], "EVENT");
}

#[tokio::test]
async fn answer_held_for_a_reconnecting_client() {
    let r = rig().await;
    let app = Keys::generate();
    let mut ws = r.ws().await;
    sub(&mut ws, &app).await;
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "connect", &[&r.a1, &r.secret(&r.a1)], "c1")).await;
    r.shared.vault().as_mut().unwrap().update_app(&r.a1, &app.public_key().to_hex(), "x", Trust::Ask).unwrap();
    let tmpl = json!({"kind": 1, "content": "later"}).to_string();
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "sign_event", &[&tmpl], "h1")).await;
    drop(ws);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let id = r.shared.pending_list()[0].0.clone();
    assert!(r.shared.approve(&id));

    // A new connection that only subscribes hears nothing...
    let mut fresh = r.ws().await;
    sub(&mut fresh, &app).await;
    assert!(next(&mut fresh, 400).await.is_none(), "held answer replayed before proof");
    // ...until it proves it is that client.
    let (_, ans) = call(&mut fresh, &app, &r.a1, request(&app, &r.a1, "ping", &[], "p1")).await;
    // Either the held answer or the ping answer comes first; both must arrive.
    let mut ids = vec![ans.unwrap()["id"].as_str().unwrap().to_string()];
    if let Some(m) = next(&mut fresh, 1500).await
        && m[0] == "EVENT"
    {
        let ev: Event = serde_json::from_value(m[2].clone()).unwrap();
        let pk = nostr::prelude::PublicKey::from_hex(&r.a1).unwrap();
        let v: Value = serde_json::from_str(&nip44::decrypt(app.secret_key(), &pk, &ev.content).unwrap()).unwrap();
        ids.push(v["id"].as_str().unwrap().to_string());
    }
    ids.sort();
    assert_eq!(ids, vec!["h1", "p1"]);
}

#[tokio::test]
async fn idle_sockets_cannot_keep_a_paired_app_out() {
    let r = rig_with(Duration::from_secs(2)).await;
    let app = Keys::generate();
    let mut ws = r.ws().await;
    sub(&mut ws, &app).await;
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "connect", &[&r.a1, &r.secret(&r.a1)], "c1")).await;

    // An attacker holds the whole unproven share with raw sockets...
    let mut idle = Vec::new();
    for _ in 0..fips_signer::door::MAX_UNTRUSTED {
        idle.push(tokio::net::TcpStream::connect(("127.0.0.1", r.port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // ...and the app's link blips (Tron D1): it must get back in.
    drop(ws);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut back = r.ws().await;
    sub(&mut back, &app).await;
    let (ok, ans) = call(&mut back, &app, &r.a1, request(&app, &r.a1, "ping", &[], "p1")).await;
    assert_eq!(ok[2], true, "{ok}");
    assert_eq!(ans.unwrap()["result"], "pong");

    // A newer flood evicts unproven sockets, never the proven app.
    let mut more = Vec::new();
    for _ in 0..fips_signer::door::MAX_UNTRUSTED * 2 {
        more.push(tokio::net::TcpStream::connect(("127.0.0.1", r.port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_, ans) = call(&mut back, &app, &r.a1, request(&app, &r.a1, "ping", &[], "p2")).await;
    assert_eq!(ans.unwrap()["result"], "pong");
    drop((idle, more));
}

#[tokio::test]
async fn unproven_connections_are_short_lived() {
    let mut sh = Shared::new(std::env::temp_dir(), None);
    sh.door.first_message = Duration::from_millis(500);
    sh.door.untrusted_life = Duration::from_secs(2);
    let shared = Arc::new(sh);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(fips_signer::door::serve(l, shared.clone()));
    let closed = |mut ws: Ws, within: u64| async move {
        tokio::time::timeout(Duration::from_millis(within), async {
            loop {
                match ws.next().await {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return true,
                    _ => {}
                }
            }
        })
        .await
            == Ok(true)
    };
    // Silent after the handshake: closed at the first-message limit.
    let silent = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}")).await.unwrap().0;
    assert!(closed(silent, 1500).await, "silent socket kept");
    // Talking but never paired: closed at its life.
    let mut talker = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}")).await.unwrap().0;
    sub(&mut talker, &Keys::generate()).await;
    assert!(closed(talker, 3500).await, "unpaired socket kept");
}

#[tokio::test]
async fn unpaired_junk_cannot_starve_paired_apps() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), "password-long").unwrap();
    let a1 = v.add_account("One", "", None).unwrap();
    let mut sh = Shared::new(dir.path().to_path_buf(), Some(v));
    sh.door.seen_unpaired_cap = 50;
    let shared = Arc::new(sh);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(fips_signer::door::serve(l, shared.clone()));
    let r = Rig { _dir: dir, shared, port, a1: a1.clone(), a2: String::new() };

    let app = Keys::generate();
    let mut ws = r.ws().await;
    sub(&mut ws, &app).await;
    call(&mut ws, &app, &a1, request(&app, &a1, "connect", &[&a1, &r.secret(&a1)], "c1")).await;

    // Tron D2: a throwaway key floods self-signed 24133s at the account.
    let junk = Keys::generate();
    let mut j = r.ws().await;
    let mut refused = 0;
    for n in 0..60 {
        send(&mut j, json!(["EVENT", request(&junk, &a1, "connect", &[&a1, "nope"], &format!("j{n}"))])).await;
    }
    while let Some(m) = next(&mut j, 800).await {
        if m[0] == "OK" && m[2] == false && m[3].as_str().unwrap_or("").starts_with("rate-limited") {
            refused += 1;
        }
    }
    assert!(refused >= 10, "unpaired budget never filled ({refused})");

    // The paired app is untouched.
    let (ok, ans) = call(&mut ws, &app, &a1, request(&app, &a1, "ping", &[], "p1")).await;
    assert_eq!(ok[2], true, "{ok}");
    assert_eq!(ans.unwrap()["result"], "pong");
}

#[tokio::test]
async fn revoked_app_cannot_be_approved() {
    let r = rig().await;
    let app = Keys::generate();
    let mut ws = r.ws().await;
    sub(&mut ws, &app).await;
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "connect", &[&r.a1, &r.secret(&r.a1)], "c1")).await;
    let client = app.public_key().to_hex();
    r.shared.vault().as_mut().unwrap().update_app(&r.a1, &client, "x", Trust::Ask).unwrap();
    let tmpl = json!({"kind": 1, "content": "x"}).to_string();
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "sign_event", &[&tmpl], "s1")).await;
    let id = r.shared.pending_list()[0].0.clone();
    // Revoked without dropping its queue (as an older build did): still no signature.
    r.shared.vault().as_mut().unwrap().revoke_app(&r.a1, &client).unwrap();
    assert!(!r.shared.approve(&id));
    assert!(next(&mut ws, 500).await.is_none());
    // And revoking through the GUI path empties the queue.
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "connect", &[&r.a1, &r.secret(&r.a1)], "c2")).await;
    r.shared.vault().as_mut().unwrap().update_app(&r.a1, &client, "x", Trust::Ask).unwrap();
    call(&mut ws, &app, &r.a1, request(&app, &r.a1, "sign_event", &[&tmpl], "s2")).await;
    assert_eq!(r.shared.pending_list().len(), 1);
    r.shared.drop_pending(&r.a1, Some(&client));
    assert!(r.shared.pending_list().is_empty());
}

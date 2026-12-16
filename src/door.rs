//! The signer's NIP-46 door on the FIPS mesh.
//!
//! It is not a relay. It listens on loopback only, and the FIPS node exports
//! it as this signer's mesh port, so a NIP-46 client reaches it through its
//! own FIPS node with no relay in between. It speaks the few NIP-01 messages
//! a NIP-46 client sends (REQ, EVENT, CLOSE):
//! - EVENT: only kind:24133 addressed (`p`) to an account on this signer is
//!   taken, once fresh, verified and not a replay. Anything else is refused.
//! - REQ: a connection only gets answers for clients it has proved it is: an
//!   answer goes only to connections that sent a fresh, verified 24133 signed
//!   by the client it answers (Tron, NV #3816 review item 3).
//!
//! Nothing is stored or forwarded. An answer no proven connection took yet is
//! held for `HOLD` in memory and replayed only to a connection that proves
//! that client, so a client that reconnects mid-request still gets it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::Event;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::nip46::KIND_NOSTR_CONNECT;
use crate::state::Shared;
use crate::vault::short;

pub const MAX_CONNECTIONS: usize = 32;
pub const MAX_SUBS: usize = 20;
pub const MAX_MESSAGE: usize = 512 * 1024;
pub const HOLD: Duration = Duration::from_secs(120);
pub const MAX_HELD: usize = 64;
pub const MAX_IN_FLIGHT: usize = 8;
/// A request older or newer than this is refused (no replays of old ones).
pub const MAX_SKEW: u64 = 120;
const MAX_SEEN: usize = 4096;

struct Conn {
    tx: mpsc::UnboundedSender<Message>,
    subs: HashMap<String, Vec<Value>>,
    /// Client pubkeys this connection sent a verified, fresh request from.
    clients: HashSet<String>,
    in_flight: usize,
}

#[derive(Default)]
struct Inner {
    conns: HashMap<u64, Conn>,
    next: u64,
    held: VecDeque<(Instant, Value)>,
    seen: VecDeque<String>,
    seen_set: HashSet<String>,
    taken: u64,
    refused: u64,
}

#[derive(Default)]
pub struct Door {
    inner: Mutex<Inner>,
}

pub struct Counters {
    pub connections: usize,
    pub taken: u64,
    pub refused: u64,
    pub held: usize,
}

impl Door {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn counters(&self) -> Counters {
        let i = self.inner();
        Counters { connections: i.conns.len(), taken: i.taken, refused: i.refused, held: i.held.len() }
    }

    /// Hands an answer to the connections that proved its client (its `p`),
    /// on their matching subscriptions; held for a reconnecting client when
    /// none took it.
    pub fn deliver(&self, ev: &Event) {
        let Ok(v) = serde_json::to_value(ev) else { return };
        let mut i = self.inner();
        let ids: Vec<u64> = i.conns.keys().copied().collect();
        if !send_to_proven(&i, &v, &ids) {
            prune_held(&mut i.held);
            i.held.push_back((Instant::now(), v));
            while i.held.len() > MAX_HELD {
                i.held.pop_front();
            }
        }
    }
}

/// Accepts mesh connections (spliced to loopback by the FIPS node) forever.
pub async fn serve(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        if shared.door.inner().conns.len() >= MAX_CONNECTIONS {
            tracing::warn!("door full, refusing a connection");
            continue;
        }
        tokio::spawn(connection(stream, shared.clone()));
    }
}

async fn connection(stream: TcpStream, shared: Arc<Shared>) {
    let config = WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
    let Ok(ws) = tokio_tungstenite::accept_async_with_config(stream, Some(config)).await else { return };
    let (mut sink, mut source) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let id = {
        let mut i = shared.door.inner();
        i.next += 1;
        let id = i.next;
        i.conns.insert(id, Conn { tx, subs: HashMap::new(), clients: HashSet::new(), in_flight: 0 });
        id
    };
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if sink.send(m).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });
    while let Some(Ok(msg)) = source.next().await {
        match msg {
            Message::Text(t) => handle(&shared, id, t.as_str()),
            Message::Close(_) => break,
            _ => {}
        }
    }
    shared.door.inner().conns.remove(&id);
    writer.abort();
}

fn send(c: &Conn, msg: Value) {
    let _ = c.tx.send(Message::text(msg.to_string()));
}

fn reply(shared: &Shared, id: u64, msg: Value) {
    if let Some(c) = shared.door.inner().conns.get(&id) {
        send(c, msg);
    }
}

fn refuse(shared: &Shared, id: u64, ev_id: &str, why: &str) {
    shared.door.inner().refused += 1;
    reply(shared, id, json!(["OK", ev_id, false, why]));
}

fn handle(shared: &Arc<Shared>, id: u64, text: &str) {
    let Ok(Value::Array(msg)) = serde_json::from_str::<Value>(text) else {
        reply(shared, id, json!(["NOTICE", "invalid: not a NIP-01 message"]));
        return;
    };
    let verb = msg.first().and_then(Value::as_str).unwrap_or("");
    match verb {
        "REQ" => {
            let Some(sub) = msg.get(1).and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 64) else {
                reply(shared, id, json!(["NOTICE", "invalid: REQ"]));
                return;
            };
            let filters: Vec<Value> = msg.iter().skip(2).filter(|f| f.is_object()).cloned().collect();
            let mut i = shared.door.inner();
            let Some(c) = i.conns.get_mut(&id) else { return };
            if !c.subs.contains_key(sub) && c.subs.len() >= MAX_SUBS {
                send(c, json!(["CLOSED", sub, "error: too many subscriptions"]));
                return;
            }
            c.subs.insert(sub.to_string(), filters);
            send(c, json!(["EOSE", sub]));
            replay_held(&mut i, id);
        }
        "CLOSE" => {
            if let Some(sub) = msg.get(1).and_then(Value::as_str)
                && let Some(c) = shared.door.inner().conns.get_mut(&id)
            {
                c.subs.remove(sub);
            }
        }
        "EVENT" => match msg.get(1) {
            Some(ev) if ev.is_object() => take(shared, id, ev),
            _ => reply(shared, id, json!(["NOTICE", "invalid: EVENT"])),
        },
        "AUTH" => {
            // Nothing here is gated by relay AUTH; NIP-46 encryption is the gate.
            if let Some(eid) = msg.get(1).and_then(|e| e.get("id")).and_then(Value::as_str) {
                reply(shared, id, json!(["OK", eid, true, ""]));
            }
        }
        _ => {
            let v: String = verb.chars().take(16).collect();
            reply(shared, id, json!(["NOTICE", format!("unsupported: {v}")]));
        }
    }
}

/// A kind:24133 request for an account here goes to the signer once its
/// signature checks and it is fresh and not a replay.
fn take(shared: &Arc<Shared>, conn: u64, raw: &Value) {
    let ev_id = raw.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    if raw.get("kind").and_then(Value::as_u64) != Some(u64::from(KIND_NOSTR_CONNECT)) {
        return refuse(shared, conn, &ev_id, "blocked: this is a NIP-46 signer, not a relay");
    }
    let at = raw.get("created_at").and_then(Value::as_u64).unwrap_or(0);
    if crate::vault::now().abs_diff(at) > MAX_SKEW {
        return refuse(shared, conn, &ev_id, "invalid: created_at too far from now");
    }
    {
        let i = shared.door.inner();
        if ev_id.is_empty() || i.seen_set.contains(&ev_id) {
            drop(i);
            return refuse(shared, conn, &ev_id, "duplicate: already taken");
        }
        match i.conns.get(&conn) {
            Some(c) if c.in_flight < MAX_IN_FLIGHT => {}
            Some(_) => {
                drop(i);
                return refuse(shared, conn, &ev_id, "rate-limited: too many requests in flight");
            }
            None => return,
        }
    }
    let Ok(ev) = serde_json::from_value::<Event>(raw.clone()) else {
        return refuse(shared, conn, &ev_id, "invalid: not an event");
    };
    // Only the first `p` tag names the account.
    let Some(account) = p_tags(raw).into_iter().next() else {
        return refuse(shared, conn, &ev_id, "blocked: no p tag");
    };
    if let Err(why) = shared.gate(&account) {
        return refuse(shared, conn, &ev_id, why);
    }
    // Id and signature: a forged id proves nothing.
    if ev.verify().is_err() {
        return refuse(shared, conn, &ev_id, "invalid: bad id or signature");
    }
    let client = ev.pubkey.to_hex();
    {
        let mut i = shared.door.inner();
        // Remembered only once verified, so junk can't push a real request out.
        if !i.seen_set.insert(ev_id.clone()) {
            drop(i);
            return refuse(shared, conn, &ev_id, "duplicate: already taken");
        }
        i.seen.push_back(ev_id.clone());
        while i.seen.len() > MAX_SEEN {
            if let Some(old) = i.seen.pop_front() {
                i.seen_set.remove(&old);
            }
        }
        i.taken += 1;
        let Some(c) = i.conns.get_mut(&conn) else { return };
        c.clients.insert(client.clone());
        c.in_flight += 1;
        send(c, json!(["OK", ev_id, true, ""]));
        replay_held(&mut i, conn);
    }
    tracing::info!(req = %short(&ev_id), account = %short(&account), client = %short(&client), "door took a request");
    let shared = shared.clone();
    tokio::task::spawn_blocking(move || {
        let answer = shared.handle(&ev, &account);
        if let Some(c) = shared.door.inner().conns.get_mut(&conn) {
            c.in_flight = c.in_flight.saturating_sub(1);
        }
        if let Some(a) = answer {
            shared.door.deliver(&a);
        }
    });
}

fn prune_held(held: &mut VecDeque<(Instant, Value)>) {
    while held.front().is_some_and(|(at, _)| at.elapsed() > HOLD) {
        held.pop_front();
    }
}

/// Held answers whose client `conn` has proved, on its matching subs.
fn replay_held(i: &mut Inner, conn: u64) {
    prune_held(&mut i.held);
    let held = std::mem::take(&mut i.held);
    let ids = [conn];
    for (at, ev) in held {
        if !send_to_proven(i, &ev, &ids) {
            i.held.push_back((at, ev));
        }
    }
}

fn send_to_proven(i: &Inner, ev: &Value, conns: &[u64]) -> bool {
    let Some(client) = p_tags(ev).into_iter().next() else { return false };
    let mut sent = false;
    for id in conns {
        let Some(c) = i.conns.get(id) else { continue };
        if !c.clients.contains(&client) {
            continue;
        }
        for (sub, filters) in &c.subs {
            if matches(ev, filters) {
                send(c, json!(["EVENT", sub, ev]));
                sent = true;
            }
        }
    }
    sent
}

pub fn p_tags(ev: &Value) -> Vec<String> {
    ev.get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let t = t.as_array()?;
            (t.len() >= 2 && t[0].as_str() == Some("p")).then(|| t[1].as_str().map(str::to_ascii_lowercase))?
        })
        .collect()
}

/// NIP-01 filter match on the fields a NIP-46 client uses (`limit` ignored).
pub fn matches(ev: &Value, filters: &[Value]) -> bool {
    let s = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    filters.iter().any(|f| {
        if let Some(kinds) = f.get("kinds").and_then(Value::as_array) {
            let k = ev.get("kind").and_then(Value::as_u64);
            if !kinds.iter().any(|x| x.as_u64() == k && k.is_some()) {
                return false;
            }
        }
        if let Some(a) = f.get("authors").and_then(Value::as_array)
            && !a.iter().any(|x| x.as_str() == Some(&s("pubkey")))
        {
            return false;
        }
        if let Some(ids) = f.get("ids").and_then(Value::as_array)
            && !ids.iter().any(|x| x.as_str() == Some(&s("id")))
        {
            return false;
        }
        if let Some(ps) = f.get("#p").and_then(Value::as_array) {
            let have: HashSet<String> = p_tags(ev).into_iter().collect();
            if !ps.iter().any(|x| x.as_str().is_some_and(|p| have.contains(&p.to_ascii_lowercase()))) {
                return false;
            }
        }
        if let Some(since) = f.get("since").and_then(Value::as_u64) {
            // A held answer can predate a fresh REQ's "since now": allow a minute.
            let at = ev.get("created_at").and_then(Value::as_u64).unwrap_or(0);
            if at + 60 < since {
                return false;
            }
        }
        true
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_match() {
        let ev = json!({"id":"aa","pubkey":"bb","kind":24133,"created_at":1000,"tags":[["p","CC"]]});
        assert!(matches(&ev, &[json!({"kinds":[24133],"#p":["cc"],"since":1050,"limit":0})]));
        assert!(!matches(&ev, &[json!({"kinds":[1]})]));
        assert!(!matches(&ev, &[json!({"#p":["dd"]})]));
        assert!(!matches(&ev, &[json!({"since":1061})]));
        assert!(!matches(&ev, &[json!({"authors":["zz"]})]));
        assert!(!matches(&ev, &[]));
    }
}

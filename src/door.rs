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
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::nip46::KIND_NOSTR_CONNECT;
use crate::state::Shared;
use crate::vault::short;

/// Sockets at once, counted from accept (before the handshake).
pub const MAX_CONNECTIONS: usize = 64;
/// Of those, ones that have not yet sent a request from a paired app. They
/// are cheap to make (node keys are free), so they get a small share and a
/// short life; paired apps always find room.
pub const MAX_UNTRUSTED: usize = 16;
/// The websocket handshake must finish within this.
pub const HANDSHAKE: Duration = Duration::from_secs(10);
/// A connection with no request from a paired app is closed after this.
pub const UNTRUSTED_LIFE: Duration = Duration::from_secs(30);
/// An unproven connection must send its first message within this. A real
/// app sends its REQ and request within milliseconds of the handshake.
pub const FIRST_MESSAGE: Duration = Duration::from_secs(5);
pub const MAX_SUBS: usize = 20;
pub const MAX_MESSAGE: usize = 512 * 1024;
pub const HOLD: Duration = Duration::from_secs(120);
pub const MAX_HELD: usize = 64;
pub const MAX_IN_FLIGHT: usize = 8;
/// A request older or newer than this is refused (no replays of old ones).
pub const MAX_SKEW: u64 = 120;
/// Request ids are remembered this long: a request is fresh for MAX_SKEW
/// either side of now, so 240 s covers every replay of it, with margin.
const SEEN_TTL: Duration = Duration::from_secs(300);
/// Past this many ids in the window, new requests are refused rather than
/// forgetting young ids (which would reopen replays). Two budgets (Tron,
/// PR #1 D2): anyone can sign a 24133 to an account here, so requests from
/// clients not paired with that account have their own small window, and
/// filling it refuses only them. Paired apps never share it.
pub const MAX_SEEN_PAIRED: usize = 100_000;
pub const MAX_SEEN_UNPAIRED: usize = 10_000;

/// Request ids seen in the last `SEEN_TTL`, up to a cap.
struct Seen {
    order: VecDeque<(Instant, String)>,
    ids: HashSet<String>,
    cap: usize,
}

impl Seen {
    fn new(cap: usize) -> Seen {
        Seen { order: VecDeque::new(), ids: HashSet::new(), cap }
    }
    fn prune(&mut self) {
        while self.order.front().is_some_and(|(at, _)| at.elapsed() > SEEN_TTL) {
            if let Some((_, old)) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
    }
    fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }
    fn full(&mut self) -> bool {
        self.prune();
        self.order.len() >= self.cap
    }
    fn insert(&mut self, id: &str) -> bool {
        if !self.ids.insert(id.to_string()) {
            return false;
        }
        self.order.push_back((Instant::now(), id.to_string()));
        true
    }
}

struct Conn {
    tx: mpsc::UnboundedSender<Message>,
    subs: HashMap<String, Vec<Value>>,
    /// Client pubkeys this connection sent a verified, fresh request from.
    clients: HashSet<String>,
    in_flight: usize,
    /// Sent a verified request from an app paired with that account.
    trusted: bool,
    /// Its place in `Inner::untrusted` until trusted.
    slot: u64,
}

struct Inner {
    conns: HashMap<u64, Conn>,
    next: u64,
    held: VecDeque<(Instant, Value)>,
    /// Sockets accepted and not yet closed, handshaking ones included.
    open: usize,
    next_slot: u64,
    /// Sockets not yet proven, oldest first, each with its close signal.
    untrusted: VecDeque<(u64, Arc<Notify>)>,
    seen_paired: Seen,
    seen_unpaired: Seen,
    taken: u64,
    refused: u64,
}

impl Default for Inner {
    fn default() -> Inner {
        Inner {
            conns: HashMap::new(),
            next: 0,
            held: VecDeque::new(),
            open: 0,
            next_slot: 0,
            untrusted: VecDeque::new(),
            seen_paired: Seen::new(MAX_SEEN_PAIRED),
            seen_unpaired: Seen::new(MAX_SEEN_UNPAIRED),
            taken: 0,
            refused: 0,
        }
    }
}

pub struct Door {
    inner: Mutex<Inner>,
    /// `UNTRUSTED_LIFE` and `FIRST_MESSAGE`; tests shorten them.
    pub untrusted_life: Duration,
    pub first_message: Duration,
    /// `MAX_SEEN_UNPAIRED`; tests lower it.
    pub seen_unpaired_cap: usize,
}

impl Default for Door {
    fn default() -> Door {
        Door { inner: Mutex::default(), untrusted_life: UNTRUSTED_LIFE, first_message: FIRST_MESSAGE, seen_unpaired_cap: MAX_SEEN_UNPAIRED }
    }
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
        let Some((slot_id, kill)) = admit(&shared.door) else {
            tracing::warn!("door full, refusing a connection");
            continue;
        };
        let slot = Slot { shared: shared.clone(), id: None, slot: slot_id, kill };
        tokio::spawn(connection(stream, slot));
    }
}

/// Counts a socket at accept. Unproven sockets have their own smaller
/// share; when it (or the whole door) is full, a random unproven socket
/// is closed to make room rather than the newcomer refused, so a re-dialing
/// attacker can't keep a reconnecting app out (Tron, PR #1 D1): the app
/// proves itself within milliseconds, the attacker's sockets never do.
/// Refused only when every place is held by proven apps.
fn admit(door: &Door) -> Option<(u64, Arc<Notify>)> {
    let mut i = door.inner();
    if i.untrusted.len() >= MAX_UNTRUSTED || i.open >= MAX_CONNECTIONS {
        // A random one, not the oldest (Tron R1): oldest-first lets a fast
        // enough dial flood always close the app's new socket before it
        // proves itself; random leaves the app a share of its tries.
        if i.untrusted.is_empty() {
            return None;
        }
        let r = u64::from_le_bytes(crate::vault::random_bytes::<8>());
        let at = (r % i.untrusted.len() as u64) as usize;
        let (_, kill) = i.untrusted.remove(at)?;
        kill.notify_one();
    }
    i.open += 1;
    i.next_slot += 1;
    let slot = i.next_slot;
    let kill = Arc::new(Notify::new());
    i.untrusted.push_back((slot, kill.clone()));
    Some((slot, kill))
}

/// A connection proved a paired app: it leaves the evictable list.
fn trust(i: &mut Inner, conn: u64) {
    let Some(c) = i.conns.get_mut(&conn) else { return };
    if c.trusted {
        return;
    }
    c.trusted = true;
    let slot = c.slot;
    i.untrusted.retain(|(s, _)| *s != slot);
}

/// One accepted socket: frees its place however the connection ends.
struct Slot {
    shared: Arc<Shared>,
    id: Option<u64>,
    slot: u64,
    kill: Arc<Notify>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut i = self.shared.door.inner();
        i.open = i.open.saturating_sub(1);
        let slot = self.slot;
        i.untrusted.retain(|(s, _)| *s != slot);
        if let Some(id) = self.id {
            i.conns.remove(&id);
        }
    }
}

async fn connection(stream: TcpStream, mut slot: Slot) {
    let shared = slot.shared.clone();
    let config = WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
    let kill = slot.kill.clone();
    let handshake = tokio::time::timeout(HANDSHAKE, tokio_tungstenite::accept_async_with_config(stream, Some(config)));
    let ws = tokio::select! {
        r = handshake => match r { Ok(Ok(ws)) => ws, _ => return },
        _ = kill.notified() => return,
    };
    let (mut sink, mut source) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let id = {
        let mut i = shared.door.inner();
        i.next += 1;
        let id = i.next;
        i.conns.insert(id, Conn { tx, subs: HashMap::new(), clients: HashSet::new(), in_flight: 0, trusted: false, slot: slot.slot });
        id
    };
    slot.id = Some(id);
    let start = tokio::time::Instant::now();
    let deadline = start + shared.door.untrusted_life;
    let mut first = Some(start + shared.door.first_message);
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if sink.send(m).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });
    loop {
        let trusted = shared.door.inner().conns.get(&id).is_some_and(|c| c.trusted);
        let next = if trusted {
            source.next().await
        } else {
            let until = first.map_or(deadline, |f| f.min(deadline));
            tokio::select! {
                r = tokio::time::timeout_at(until, source.next()) => match r {
                    Ok(m) => m,
                    // Silent at first, or no paired app in time: its place goes back.
                    Err(_) => break,
                },
                // Evicted to make room for a newer socket.
                _ = kill.notified() => break,
            }
        };
        first = None;
        match next {
            Some(Ok(Message::Text(t))) => handle(&shared, id, t.as_str()),
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    drop(slot);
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
        if ev_id.is_empty() || i.seen_paired.contains(&ev_id) || i.seen_unpaired.contains(&ev_id) {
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
    let paired = shared.vault().as_ref().is_some_and(|v| v.app(&account, &client).is_some());
    {
        let mut i = shared.door.inner();
        // Remembered only once verified; unpaired clients (pairing attempts,
        // or anyone with a throwaway key) have their own budget.
        let (full, why) = if paired {
            (i.seen_paired.full(), "rate-limited: too many requests")
        } else {
            i.seen_unpaired.cap = shared.door.seen_unpaired_cap;
            (i.seen_unpaired.full(), "rate-limited: too many pairing attempts; try again in a few minutes")
        };
        if full {
            drop(i);
            return refuse(shared, conn, &ev_id, why);
        }
        let fresh = if paired { i.seen_paired.insert(&ev_id) } else { i.seen_unpaired.insert(&ev_id) };
        if !fresh {
            drop(i);
            return refuse(shared, conn, &ev_id, "duplicate: already taken");
        }
        i.taken += 1;
        if paired {
            trust(&mut i, conn);
        }
        let Some(c) = i.conns.get_mut(&conn) else { return };
        c.clients.insert(client.clone());
        c.in_flight += 1;
        send(c, json!(["OK", ev_id, true, ""]));
        replay_held(&mut i, conn);
    }
    tracing::info!(req = %short(&ev_id), account = %short(&account), client = %short(&client), "door took a request");
    let shared = shared.clone();
    let was_paired = paired;
    tokio::task::spawn_blocking(move || {
        let answer = shared.handle(&ev, &account);
        let paired = !was_paired && shared.vault().as_ref().is_some_and(|v| v.app(&account, &client).is_some());
        let mut i = shared.door.inner();
        if let Some(c) = i.conns.get_mut(&conn) {
            c.in_flight = c.in_flight.saturating_sub(1);
        }
        // Paired just now (a connect with the right secret).
        if paired {
            trust(&mut i, conn);
        }
        drop(i);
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

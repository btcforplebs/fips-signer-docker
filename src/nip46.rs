//! NIP-46 on the signer side: open a kind:24133 request, decide, run the
//! method, and seal the answer. Pure apart from the keys it is given, so the
//! rules can be tested without a mesh.

use anyhow::{Result, anyhow, bail};
use nostr::nips::{nip04, nip44};
use nostr::prelude::{Event, Keys, Kind, PublicKey, Tag, Tags, Timestamp, UnsignedEvent};
use serde::{Deserialize, Serialize};

use crate::vault::Trust;

pub const KIND_NOSTR_CONNECT: u16 = 24133;

/// Encryption the request came in; the answer uses the same.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    Nip44,
    Nip04,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct Request {
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct Response {
    pub id: String,
    pub result: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl Response {
    pub fn ok(id: &str, result: String) -> Response {
        Response { id: id.to_string(), result, error: String::new() }
    }
    pub fn err(id: &str, error: impl Into<String>) -> Response {
        Response { id: id.to_string(), result: String::new(), error: error.into() }
    }
}

/// Requests bigger than this are refused before decryption.
pub const MAX_CONTENT: usize = 256 * 1024;

/// Decrypts and parses a request sent to `keys` by `ev.pubkey`.
pub fn open(keys: &Keys, ev: &Event) -> Result<(Request, Scheme)> {
    if ev.content.len() > MAX_CONTENT {
        bail!("request too large");
    }
    let sk = keys.secret_key();
    let (plain, scheme) = if ev.content.contains("?iv=") {
        (nip04::decrypt(sk, &ev.pubkey, &ev.content)?, Scheme::Nip04)
    } else {
        (nip44::decrypt(sk, &ev.pubkey, &ev.content)?, Scheme::Nip44)
    };
    let req: Request = serde_json::from_str(&plain).map_err(|_| anyhow!("not a NIP-46 request"))?;
    if req.id.is_empty() || req.id.len() > 128 || req.method.len() > 64 {
        bail!("bad request id or method");
    }
    Ok((req, scheme))
}

/// The answer event: kind:24133 from the account to the client.
pub fn seal(keys: &Keys, client: &PublicKey, scheme: Scheme, resp: &Response) -> Result<Event> {
    let json = serde_json::to_string(resp)?;
    let content = match scheme {
        Scheme::Nip44 => nip44::encrypt(keys.secret_key(), client, json, nip44::Version::V2)?,
        Scheme::Nip04 => nip04::encrypt(keys.secret_key(), client, json)?,
    };
    sign(keys, Kind::from(KIND_NOSTR_CONNECT), Tags::from_list(vec![Tag::public_key(*client)]), content, Timestamp::now())
}

fn sign(keys: &Keys, kind: Kind, tags: Tags, content: String, at: Timestamp) -> Result<Event> {
    let unsigned = UnsignedEvent::new(keys.public_key(), at, kind, tags, content);
    let id = unsigned.compute_id();
    let sig = keys.sign_schnorr(id.as_bytes());
    Ok(unsigned.add_signature(sig)?)
}

/// What the policy says about one request.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

/// The kinds Medium trust signs without asking: everyday posting and the
/// logins and wrappers apps need for it. Everything else asks (Tron, PR #1
/// M2): a denylist missed request-to-vanish (62), HTTP and Blossom auth
/// (27235, 24242), lists, and addressable 3xxxx events that overwrite.
pub const MEDIUM_AUTO_KINDS: &[u16] = &[
    1,     // note
    6,     // repost
    7,     // reaction
    13,    // sealed DM (inside a gift wrap)
    16,    // generic repost
    1059,  // gift wrap
    1111,  // comment
    9734,  // zap request
    22242, // relay login (NIP-42)
];

/// The kind a `sign_event` request wants signed, if it parses.
pub fn requested_kind(req: &Request) -> Option<u16> {
    if req.method != "sign_event" {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(req.params.first()?).ok()?;
    v.get("kind")?.as_u64().and_then(|k| u16::try_from(k).ok())
}

pub fn decide(trust: Trust, req: &Request) -> Decision {
    match req.method.as_str() {
        "connect" | "ping" | "get_public_key" => Decision::Allow,
        "sign_event" => match trust {
            Trust::Full => Decision::Allow,
            Trust::Ask => Decision::Ask,
            Trust::Medium => match requested_kind(req) {
                Some(k) if MEDIUM_AUTO_KINDS.contains(&k) => Decision::Allow,
                // Anything else, or a kind we can't read: a person looks at it.
                _ => Decision::Ask,
            },
        },
        "nip04_encrypt" | "nip04_decrypt" | "nip44_encrypt" | "nip44_decrypt" => match trust {
            Trust::Full | Trust::Medium => Decision::Allow,
            Trust::Ask => Decision::Ask,
        },
        _ => Decision::Deny,
    }
}

/// Runs an allowed method (never `connect`, which pairing handles).
pub fn run(keys: &Keys, req: &Request) -> Result<String, String> {
    let p = |i: usize| req.params.get(i).map(String::as_str).ok_or_else(|| format!("missing param {i}"));
    let peer = |s: &str| PublicKey::parse(s).map_err(|_| "bad pubkey".to_string());
    let sk = keys.secret_key();
    match req.method.as_str() {
        "ping" => Ok("pong".into()),
        "get_public_key" => Ok(keys.public_key().to_hex()),
        "sign_event" => sign_event(keys, p(0)?),
        "nip44_encrypt" => nip44::encrypt(sk, &peer(p(0)?)?, p(1)?, nip44::Version::V2).map_err(|e| e.to_string()),
        "nip44_decrypt" => nip44::decrypt(sk, &peer(p(0)?)?, p(1)?).map_err(|e| e.to_string()),
        "nip04_encrypt" => nip04::encrypt(sk, &peer(p(0)?)?, p(1)?).map_err(|e| e.to_string()),
        "nip04_decrypt" => nip04::decrypt(sk, &peer(p(0)?)?, p(1)?).map_err(|e| e.to_string()),
        m => Err(format!("unsupported method {}", m.chars().take(32).collect::<String>())),
    }
}

#[derive(Deserialize)]
struct Template {
    kind: u16,
    #[serde(default)]
    content: String,
    #[serde(default)]
    tags: Vec<Vec<String>>,
    #[serde(default)]
    created_at: Option<u64>,
    #[serde(default)]
    pubkey: Option<String>,
}

fn sign_event(keys: &Keys, raw: &str) -> Result<String, String> {
    let t: Template = serde_json::from_str(raw).map_err(|_| "bad event template".to_string())?;
    if let Some(pk) = t.pubkey.as_deref().filter(|s| !s.is_empty())
        && !pk.eq_ignore_ascii_case(&keys.public_key().to_hex())
    {
        return Err("event pubkey is not this account".into());
    }
    let tags = t.tags.into_iter().map(Tag::parse).collect::<Result<Vec<_>, _>>().map_err(|_| "bad tag".to_string())?;
    let at = t.created_at.map(Timestamp::from).unwrap_or_else(Timestamp::now);
    let ev = sign(keys, Kind::from(t.kind), Tags::from_list(tags), t.content, at).map_err(|e| e.to_string())?;
    serde_json::to_string(&ev).map_err(|e| e.to_string())
}

/// Plain names for the kinds a person is most often asked about.
pub fn kind_name(kind: u64) -> &'static str {
    match kind {
        0 => "Profile change",
        1 => "Note",
        3 => "Follow list change",
        5 => "Deletion",
        6 | 16 => "Repost",
        7 => "Reaction",
        1059 => "Private message wrap",
        9734 => "Zap request",
        10000 => "Mute list change",
        10002 => "Relay list change",
        10050 => "DM relay list change",
        22242 => "Relay login",
        24133 => "Signer message",
        27235 => "HTTP login",
        24242 => "Blossom upload/delete auth",
        62 => "Request to vanish (relays delete the account)",
        10001 => "Pinned list change",
        10003 => "Bookmarks change",
        10063 => "Media server list change",
        30023 => "Article",
        _ => "Event",
    }
}

/// A short, safe preview of what a request asks for, for the approvals list.
pub fn preview(req: &Request) -> String {
    let cut = |s: &str| -> String {
        let s: String = s.chars().filter(|c| !c.is_control() || *c == ' ').take(160).collect();
        s
    };
    match req.method.as_str() {
        "sign_event" => {
            let v: serde_json::Value = req.params.first().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
            let kind = v.get("kind").and_then(|k| k.as_u64());
            let content = cut(v.get("content").and_then(|c| c.as_str()).unwrap_or(""));
            let what = match kind {
                Some(k) => format!("{} (kind {k})", kind_name(k)),
                None => "An event it could not read".to_string(),
            };
            if content.trim().is_empty() { what } else { format!("{what}: {content}") }
        }
        "nip04_encrypt" | "nip44_encrypt" => {
            format!("encrypt for {}", cut(req.params.first().map(String::as_str).unwrap_or("?")).chars().take(16).collect::<String>())
        }
        "nip04_decrypt" | "nip44_decrypt" => {
            format!("decrypt from {}", cut(req.params.first().map(String::as_str).unwrap_or("?")).chars().take(16).collect::<String>())
        }
        m => cut(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_request(client: &Keys, signer: &PublicKey, req: &Request, scheme: Scheme) -> Event {
        let json = serde_json::to_string(req).unwrap();
        let content = match scheme {
            Scheme::Nip44 => nip44::encrypt(client.secret_key(), signer, json, nip44::Version::V2).unwrap(),
            Scheme::Nip04 => nip04::encrypt(client.secret_key(), signer, json).unwrap(),
        };
        sign(client, Kind::from(KIND_NOSTR_CONNECT), Tags::from_list(vec![Tag::public_key(*signer)]), content, Timestamp::now()).unwrap()
    }

    fn req(method: &str, params: &[&str]) -> Request {
        Request { id: "r1".into(), method: method.into(), params: params.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn round_trip_both_schemes() {
        let account = Keys::generate();
        let client = Keys::generate();
        for scheme in [Scheme::Nip44, Scheme::Nip04] {
            let ev = client_request(&client, &account.public_key(), &req("get_public_key", &[]), scheme);
            let (r, s) = open(&account, &ev).unwrap();
            assert_eq!(s, scheme);
            let out = run(&account, &r).unwrap();
            assert_eq!(out, account.public_key().to_hex());
            let answer = seal(&account, &client.public_key(), s, &Response::ok(&r.id, out)).unwrap();
            answer.verify().unwrap();
            assert_eq!(answer.kind, Kind::from(KIND_NOSTR_CONNECT));
            let plain = match scheme {
                Scheme::Nip44 => nip44::decrypt(client.secret_key(), &account.public_key(), &answer.content).unwrap(),
                Scheme::Nip04 => nip04::decrypt(client.secret_key(), &account.public_key(), &answer.content).unwrap(),
            };
            assert!(plain.contains(&account.public_key().to_hex()));
        }
    }

    #[test]
    fn sign_event_signs_as_the_account_only() {
        let account = Keys::generate();
        let tmpl = r#"{"kind":1,"content":"hi","tags":[["t","x"]],"created_at":1700000000}"#;
        let out = run(&account, &req("sign_event", &[tmpl])).unwrap();
        let ev: Event = serde_json::from_str(&out).unwrap();
        ev.verify().unwrap();
        assert_eq!(ev.pubkey, account.public_key());
        assert_eq!(ev.content, "hi");
        let other = Keys::generate().public_key().to_hex();
        let bad = format!(r#"{{"kind":1,"content":"x","pubkey":"{other}"}}"#);
        assert!(run(&account, &req("sign_event", &[&bad])).is_err());
    }

    #[test]
    fn policy() {
        let note = req("sign_event", &[r#"{"kind":1,"content":""}"#]);
        let profile = req("sign_event", &[r#"{"kind":0,"content":""}"#]);
        let junk = req("sign_event", &["not json"]);
        let dec = req("nip44_decrypt", &["x", "y"]);
        assert_eq!(decide(Trust::Full, &profile), Decision::Allow);
        assert_eq!(decide(Trust::Medium, &note), Decision::Allow);
        assert_eq!(decide(Trust::Medium, &profile), Decision::Ask);
        assert_eq!(decide(Trust::Medium, &junk), Decision::Ask);
        for k in [62, 27235, 24242, 30023, 30000, 10001, 10003, 10006, 10063, 5, 3, 0] {
            let r = req("sign_event", &[&format!(r#"{{"kind":{k},"content":""}}"#)]);
            assert_eq!(decide(Trust::Medium, &r), Decision::Ask, "kind {k} signed without asking");
        }
        for k in [1, 7, 1059, 22242] {
            let r = req("sign_event", &[&format!(r#"{{"kind":{k},"content":""}}"#)]);
            assert_eq!(decide(Trust::Medium, &r), Decision::Allow, "kind {k}");
        }
        assert_eq!(decide(Trust::Ask, &note), Decision::Ask);
        assert_eq!(decide(Trust::Medium, &dec), Decision::Allow);
        assert_eq!(decide(Trust::Ask, &dec), Decision::Ask);
        assert_eq!(decide(Trust::Full, &req("get_public_key", &[])), Decision::Allow);
        assert_eq!(decide(Trust::Full, &req("delete_everything", &[])), Decision::Deny);
    }

    #[test]
    fn wrong_recipient_cannot_open() {
        let account = Keys::generate();
        let other = Keys::generate();
        let client = Keys::generate();
        let ev = client_request(&client, &account.public_key(), &req("ping", &[]), Scheme::Nip44);
        assert!(open(&other, &ev).is_err());
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;
    #[test]
    fn names_the_kind() {
        let r = |p: &str| Request { id: "x".into(), method: "sign_event".into(), params: vec![p.into()] };
        assert_eq!(preview(&r(r#"{"kind":5,"content":""}"#)), "Deletion (kind 5)");
        assert_eq!(preview(&r(r#"{"kind":1,"content":"hi"}"#)), "Note (kind 1): hi");
        assert_eq!(preview(&r("junk")), "An event it could not read");
    }
}

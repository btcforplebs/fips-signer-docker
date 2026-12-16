//! The signer's shared state and the request flow:
//! door → `handle` → policy → sign now, or wait for a person in the GUI.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nostr::prelude::{Event, Keys, PublicKey};

use crate::door::Door;
use crate::nip46::{self, Decision, Request, Response, Scheme};
use crate::vault::{self, Vault, short};

/// Requests waiting for a person, all apps together.
pub const MAX_PENDING: usize = 100;
/// Per app, so one app can't fill the list.
pub const MAX_PENDING_PER_APP: usize = 20;
/// A waiting request nobody answered is dropped after this.
pub const PENDING_TTL: Duration = Duration::from_secs(600);
const MAX_ACTIVITY: usize = 200;

pub struct Pending {
    pub id: String,
    pub account: String,
    pub client: String,
    pub method: String,
    pub preview: String,
    pub at: u64,
    created: Instant,
    req: Request,
    scheme: Scheme,
}

#[derive(Clone)]
pub struct Activity {
    pub at: u64,
    pub account: String,
    pub client: String,
    pub method: String,
    pub outcome: String,
}

#[derive(Clone, Default)]
pub struct NodeInfo {
    pub npub: String,
    pub hex: String,
    pub udp_port: u16,
    pub advertise: Vec<String>,
    pub error: Option<String>,
}

pub struct Shared {
    pub data_dir: PathBuf,
    /// None until the admin password is set in the GUI.
    pub vault: Mutex<Option<Vault>>,
    pub door: Door,
    pub pending: Mutex<Vec<Pending>>,
    pub activity: Mutex<VecDeque<Activity>>,
    pub node: Mutex<NodeInfo>,
    /// Bumped on anything the dashboard shows, so it can reload.
    pub version: AtomicU64,
}

impl Shared {
    pub fn new(data_dir: PathBuf, vault: Option<Vault>) -> Shared {
        Shared {
            data_dir,
            vault: Mutex::new(vault),
            door: Door::default(),
            pending: Mutex::new(Vec::new()),
            activity: Mutex::new(VecDeque::new()),
            node: Mutex::new(NodeInfo::default()),
            version: AtomicU64::new(1),
        }
    }

    pub fn bump(&self) {
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    pub fn vault(&self) -> std::sync::MutexGuard<'_, Option<Vault>> {
        self.vault.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the door may take a request for `account`, and if not why.
    pub fn gate(&self, account: &str) -> Result<(), &'static str> {
        let v = self.vault();
        let Some(v) = v.as_ref() else { return Err("restricted: this signer is not set up") };
        if !v.has_account(account) {
            return Err("blocked: not addressed to an account on this signer");
        }
        if !v.is_unlocked() {
            return Err("restricted: this signer is locked; log in to its GUI");
        }
        Ok(())
    }

    fn note(&self, account: &str, client: &str, method: &str, outcome: impl Into<String>) {
        let mut a = self.activity.lock().unwrap_or_else(|e| e.into_inner());
        a.push_front(Activity {
            at: vault::now(),
            account: account.to_string(),
            client: client.to_string(),
            method: method.chars().take(32).collect(),
            outcome: outcome.into(),
        });
        a.truncate(MAX_ACTIVITY);
        drop(a);
        self.bump();
    }

    /// One verified request for `account`. The answer to send now, if any:
    /// a request that waits for a person is answered from `approve`/`deny`.
    pub fn handle(&self, ev: &Event, account: &str) -> Option<Event> {
        let client = ev.pubkey.to_hex();
        let (keys, app) = {
            let v = self.vault();
            let v = v.as_ref()?;
            (v.keys(account)?, v.app(account, &client).cloned())
        };
        let (req, scheme) = match nip46::open(&keys, ev) {
            Ok(x) => x,
            Err(_) => {
                self.note(account, &client, "?", "refused: unreadable");
                return None;
            }
        };
        let answer = |resp: Response| nip46::seal(&keys, &ev.pubkey, scheme, &resp).ok();

        if req.method == "connect" {
            if let Some(target) = req.params.first().filter(|t| !t.is_empty())
                && !target.eq_ignore_ascii_case(account)
            {
                self.note(account, &client, "connect", "refused: other signer");
                return answer(Response::err(&req.id, "this link is for another signer"));
            }
            if app.is_some() {
                self.note(account, &client, "connect", "ok");
                return answer(Response::ok(&req.id, "ack".into()));
            }
            let secret = req.params.get(1).map(String::as_str).unwrap_or("");
            let paired = {
                let mut v = self.vault();
                v.as_mut().map(|v| v.pair(account, &client, secret))
            };
            return match paired {
                Some(Ok(())) => {
                    self.note(account, &client, "connect", "paired");
                    answer(Response::ok(&req.id, "ack".into()))
                }
                _ => {
                    self.note(account, &client, "connect", "refused: no or used secret");
                    answer(Response::err(&req.id, "unauthorized: open a fresh link from the signer"))
                }
            };
        }

        let Some(app) = app else {
            self.note(account, &client, &req.method, "refused: not paired");
            return answer(Response::err(&req.id, "unauthorized: this app is not paired"));
        };
        if let Some(v) = self.vault().as_mut() {
            v.touch_app(account, &client);
        }
        match nip46::decide(app.trust, &req) {
            Decision::Allow => {
                let resp = respond(&keys, &req);
                let outcome = if resp.error.is_empty() { "ok".to_string() } else { format!("error: {}", resp.error) };
                self.note(account, &client, &label(&req), outcome);
                answer(resp)
            }
            Decision::Deny => {
                self.note(account, &client, &req.method, "refused: unsupported");
                answer(Response::err(&req.id, "unsupported method"))
            }
            Decision::Ask => match self.queue(account, &client, req.clone(), scheme) {
                Ok(()) => {
                    self.note(account, &client, &label(&req), "waiting for you");
                    None
                }
                Err(e) => {
                    self.note(account, &client, &label(&req), format!("refused: {e}"));
                    answer(Response::err(&req.id, e))
                }
            },
        }
    }

    fn queue(&self, account: &str, client: &str, req: Request, scheme: Scheme) -> Result<(), &'static str> {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|x| x.created.elapsed() < PENDING_TTL);
        if p.len() >= MAX_PENDING || p.iter().filter(|x| x.account == account && x.client == client).count() >= MAX_PENDING_PER_APP {
            return Err("too many requests waiting for approval");
        }
        p.push(Pending {
            id: hex::encode(vault::random_bytes::<12>()),
            account: account.to_string(),
            client: client.to_string(),
            method: req.method.clone(),
            preview: nip46::preview(&req),
            at: vault::now(),
            created: Instant::now(),
            req,
            scheme,
        });
        drop(p);
        self.bump();
        Ok(())
    }

    pub fn pending_list(&self) -> Vec<(String, String, String, String, String, u64)> {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|x| x.created.elapsed() < PENDING_TTL);
        p.iter().map(|x| (x.id.clone(), x.account.clone(), x.client.clone(), x.method.clone(), x.preview.clone(), x.at)).collect()
    }

    fn take_pending(&self, id: &str) -> Option<Pending> {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let i = p.iter().position(|x| x.id == id)?;
        Some(p.remove(i))
    }

    /// A person said yes: run it and send the answer.
    pub fn approve(&self, id: &str) -> bool {
        self.finish(id, true)
    }

    /// A person said no: the app gets an error, not silence.
    pub fn deny(&self, id: &str) -> bool {
        self.finish(id, false)
    }

    fn finish(&self, id: &str, yes: bool) -> bool {
        let Some(p) = self.take_pending(id) else { return false };
        // An app removed since it asked gets nothing, not even a "no".
        let Some(keys) = self.vault().as_ref().filter(|v| v.app(&p.account, &p.client).is_some()).and_then(|v| v.keys(&p.account)) else {
            return false;
        };
        let Ok(client) = PublicKey::from_hex(&p.client) else { return false };
        let resp = if yes { respond(&keys, &p.req) } else { Response::err(&p.req.id, "denied by the signer's owner") };
        let outcome = match (yes, resp.error.is_empty()) {
            (false, _) => "denied".to_string(),
            (true, true) => "approved".to_string(),
            (true, false) => format!("error: {}", resp.error),
        };
        self.note(&p.account, &p.client, &label(&p.req), outcome);
        if let Ok(ev) = nip46::seal(&keys, &client, p.scheme, &resp) {
            self.door.deliver(&ev);
        }
        true
    }

    /// Forgets waiting requests from an app (or every app of an account),
    /// when it is removed.
    pub fn drop_pending(&self, account: &str, client: Option<&str>) {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| !(p.account == account && client.is_none_or(|c| p.client == c)));
        self.bump();
    }

    /// Locking forgets the key and every waiting request.
    pub fn lock(&self) {
        if let Some(v) = self.vault().as_mut() {
            v.lock();
        }
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.bump();
    }
}

fn respond(keys: &Keys, req: &Request) -> Response {
    match nip46::run(keys, req) {
        Ok(r) => Response::ok(&req.id, r),
        Err(e) => Response::err(&req.id, e),
    }
}

/// "sign_event (kind 1)" for the activity list.
fn label(req: &Request) -> String {
    match nip46::requested_kind(req) {
        Some(k) => format!("{} (kind {k})", req.method),
        None => req.method.clone(),
    }
}

/// For logs: never more than a prefix of any key.
#[allow(dead_code)]
pub fn log_id(hex: &str) -> &str {
    short(hex)
}

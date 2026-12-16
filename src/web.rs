//! The web GUI, behind one admin password. Server-rendered HTML with a
//! session cookie and a CSRF token on every form; one small script for copy
//! buttons and reloading when something new is waiting.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use nostr::nips::nip19::ToBech32;
use nostr::prelude::PublicKey;

use crate::link;
use crate::state::Shared;
use crate::vault::{self, Trust, Vault};

const COOKIE: &str = "fs_session";
const SESSION_IDLE: Duration = Duration::from_secs(12 * 3600);
const MIN_PASSWORD: usize = 12;
const MAX_FAILS_PER_MIN: usize = 5;

struct Session {
    csrf: String,
    last: Instant,
}

pub struct Web {
    shared: Arc<Shared>,
    sessions: Mutex<HashMap<String, Session>>,
    fails: Mutex<Vec<Instant>>,
    /// Printed to the container log at start while no vault exists; `/setup`
    /// needs it, so a page the owner happens to open cannot set the password.
    setup_token: Mutex<Option<String>>,
    /// One password check at a time: each one is 64 MiB of Argon2.
    argon: tokio::sync::Semaphore,
    /// `Host` values the GUI answers besides loopback names (SIGNER_GUI_HOSTS).
    hosts: Vec<String>,
}

type Ctx = State<Arc<Web>>;
type Fields = Form<HashMap<String, String>>;

pub fn router(shared: Arc<Shared>, hosts: Vec<String>) -> Router {
    let setup_token = shared.vault().is_none().then(|| {
        let t = hex::encode(vault::random_bytes::<8>());
        tracing::warn!("setup token (needed once, to set the admin password): {t}");
        t
    });
    let web = Arc::new(Web {
        shared,
        sessions: Mutex::new(HashMap::new()),
        fails: Mutex::new(Vec::new()),
        setup_token: Mutex::new(setup_token),
        argon: tokio::sync::Semaphore::new(1),
        hosts: hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect(),
    });
    Router::new()
        .route("/", get(index))
        .route("/app.css", get(|| async { asset("text/css", include_str!("../web/app.css")) }))
        .route("/app.js", get(|| async { asset("text/javascript", include_str!("../web/app.js")) }))
        .route("/setup", post(setup))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/lock", post(lock))
        .route("/accounts/add", post(account_add))
        .route("/accounts/remove", post(account_remove))
        .route("/accounts/export", post(account_export))
        .route("/accounts/rename", post(account_rename))
        .route("/accounts/rotate", post(account_rotate))
        .route("/apps/update", post(app_update))
        .route("/apps/revoke", post(app_revoke))
        .route("/pending/approve", post(pending_approve))
        .route("/pending/deny", post(pending_deny))
        .route("/api/version", get(api_version))
        .route("/api/state", get(api_state))
        .layer(axum::middleware::from_fn_with_state(web.clone(), guard))
        .with_state(web)
}

/// Loopback names answer on any port; anything else must be listed. This
/// stops DNS rebinding (a page whose name now points at 127.0.0.1).
fn host_allowed(host: &str, extra: &[String]) -> bool {
    let host = host.trim().to_ascii_lowercase();
    if extra.contains(&host) {
        return true;
    }
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host.as_str(), |(n, p)| if p.parse::<u16>().is_ok() { n } else { host.as_str() }),
    };
    matches!(name, "127.0.0.1" | "localhost" | "::1")
}

/// A browser POST from another site carries its Origin, or at least
/// Sec-Fetch-Site; both must say this page. No header: not a browser.
fn same_origin(headers: &HeaderMap, host: &str) -> bool {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_ascii_lowercase);
    if let Some(origin) = h("origin") {
        let host = host.to_ascii_lowercase();
        return origin == format!("http://{host}") || origin == format!("https://{host}");
    }
    match h("sec-fetch-site").as_deref() {
        None | Some("same-origin") | Some("none") => true,
        Some(_) => false,
    }
}

async fn guard(State(w): Ctx, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if !host_allowed(&host, &w.hosts) {
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host; add it to SIGNER_GUI_HOSTS").into_response();
    }
    if req.method() == axum::http::Method::POST && !same_origin(req.headers(), &host) {
        return (StatusCode::FORBIDDEN, "cross-site request refused").into_response();
    }
    next.run(req).await
}

// MARK: - plumbing

fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    r
}

fn asset(ct: &'static str, body: &'static str) -> Response {
    let mut r = ([(header::CONTENT_TYPE, ct)], body).into_response();
    r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

fn html(body: String) -> Response {
    harden(([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response())
}

fn back(msg: &str) -> Response {
    let q: String = msg.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    harden(Redirect::to(&format!("/?m={q}")).into_response())
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').map(str::trim).find_map(|kv| kv.strip_prefix(&format!("{COOKIE}=")).map(str::to_string))
}

impl Web {
    /// The session's CSRF token when the request carries a live session.
    fn session(&self, headers: &HeaderMap) -> Option<String> {
        let token = cookie_token(headers)?;
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        s.retain(|_, v| v.last.elapsed() < SESSION_IDLE);
        let sess = s.get_mut(&token)?;
        sess.last = Instant::now();
        Some(sess.csrf.clone())
    }

    /// A live session and a matching CSRF field, or nothing happens.
    fn authorized(&self, headers: &HeaderMap, f: &HashMap<String, String>) -> bool {
        use subtle::ConstantTimeEq;
        let Some(csrf) = self.session(headers) else { return false };
        let sent = f.get("csrf").map(String::as_str).unwrap_or("");
        bool::from(csrf.as_bytes().ct_eq(sent.as_bytes())) && self.shared.vault().as_ref().is_some_and(Vault::is_unlocked)
    }

    fn new_session(&self) -> Response {
        let token = hex::encode(vault::random_bytes::<32>());
        let csrf = hex::encode(vault::random_bytes::<16>());
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(token.clone(), Session { csrf, last: Instant::now() });
        let mut r = Redirect::to("/").into_response();
        let c = format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}", SESSION_IDLE.as_secs());
        r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).expect("cookie"));
        harden(r)
    }

    /// Takes a try slot before any key derivation, so parallel tries can't
    /// all pass the check; a right password gives its slot back.
    fn take_try(&self) -> Option<Instant> {
        let mut f = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        f.retain(|t| t.elapsed() < Duration::from_secs(60));
        if f.len() >= MAX_FAILS_PER_MIN {
            return None;
        }
        let t = Instant::now();
        f.push(t);
        Some(t)
    }

    fn give_back(&self, t: Instant) {
        self.fails.lock().unwrap_or_else(|e| e.into_inner()).retain(|x| *x != t);
    }

    /// Checks the admin password: throttled, one at a time, and without
    /// holding the vault. The key when it is right.
    async fn check_password(&self, pw: String) -> Result<zeroize::Zeroizing<[u8; 32]>, &'static str> {
        let Some(slot) = self.take_try() else { return Err("Too many tries. Wait a minute.") };
        let Some(unlocker) = self.shared.vault().as_ref().map(Vault::unlocker) else { return Err("Set up the signer first.") };
        let _permit = self.argon.acquire().await.map_err(|_| "Busy.")?;
        match tokio::task::spawn_blocking(move || unlocker.open(&pw)).await.ok().flatten() {
            Some(key) => {
                self.give_back(slot);
                Ok(key)
            }
            None => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Err("Wrong password.")
            }
        }
    }
}

// MARK: - auth

async fn setup(State(w): Ctx, Form(f): Fields) -> Response {
    let pw = f.get("password").cloned().unwrap_or_default();
    if pw.chars().count() < MIN_PASSWORD {
        return back(&format!("Use at least {MIN_PASSWORD} characters."));
    }
    if Some(&pw) != f.get("password2") {
        return back("The two passwords differ.");
    }
    {
        use subtle::ConstantTimeEq;
        let token = w.setup_token.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let sent = f.get("token").map(String::as_str).unwrap_or("").trim();
        let ok = token.is_some_and(|t| bool::from(t.as_bytes().ct_eq(sent.as_bytes())));
        if !ok {
            return back("Wrong setup token. It is in the container log (docker logs).");
        }
    }
    let dir = w.shared.data_dir.clone();
    {
        if w.shared.vault().is_some() {
            return back("This signer is already set up.");
        }
    }
    let Ok(_permit) = w.argon.acquire().await else { return back("Busy.") };
    let made = tokio::task::spawn_blocking(move || Vault::create(&dir, &pw)).await;
    match made {
        Ok(Ok(v)) => {
            let mut slot = w.shared.vault();
            if slot.is_some() {
                return back("This signer is already set up.");
            }
            *slot = Some(v);
            drop(slot);
            *w.setup_token.lock().unwrap_or_else(|e| e.into_inner()) = None;
            w.shared.bump();
            w.new_session()
        }
        _ => back("Could not write the vault; check the data volume."),
    }
}

async fn login(State(w): Ctx, Form(f): Fields) -> Response {
    let pw = f.get("password").cloned().unwrap_or_default();
    match w.check_password(pw).await {
        Ok(key) => {
            if let Some(v) = w.shared.vault().as_mut() {
                v.accept(key);
            }
        }
        Err(e) => return back(e),
    }
    w.shared.bump();
    w.new_session()
}

async fn logout(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if w.authorized(&headers, &f)
        && let Some(t) = cookie_token(&headers)
    {
        w.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&t);
    }
    back("Logged out. The signer keeps signing until you lock it.")
}

async fn lock(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    w.shared.lock();
    w.sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
    back("Locked. Nothing is signed until someone logs in.")
}

// MARK: - actions

fn field<'a>(f: &'a HashMap<String, String>, k: &str) -> &'a str {
    f.get(k).map(String::as_str).unwrap_or("")
}

async fn account_add(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let node = w.shared.node.lock().unwrap_or_else(|e| e.into_inner()).hex.clone();
    let r = w
        .shared
        .vault()
        .as_mut()
        .map(|v| v.add_account(field(&f, "label"), field(&f, "nsec"), Some(&node).filter(|n| !n.is_empty()).map(String::as_str)));
    w.shared.bump();
    match r {
        Some(Ok(_)) => back("Account added."),
        Some(Err(e)) => back(&format!("Not added: {e}.")),
        None => back("Set up the signer first."),
    }
}

async fn account_remove(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    if field(&f, "confirm").trim() != "delete" {
        return back("Type delete to remove the account.");
    }
    let r = w.shared.vault().as_mut().map(|v| v.remove_account(field(&f, "account")));
    w.shared.drop_pending(field(&f, "account"), None);
    w.shared.bump();
    match r {
        Some(Ok(())) => back("Account removed. Its key is gone from this signer."),
        _ => back("No such account."),
    }
}

/// Shows an account's nsec once, after the admin password is typed again.
async fn account_export(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    if let Err(e) = w.check_password(field(&f, "password").to_string()).await {
        return back(e);
    }
    let acct = field(&f, "account");
    let (label, nsec) = {
        let v = w.shared.vault();
        let Some(v) = v.as_ref() else { return back("Set up the signer first.") };
        let Some(a) = v.account(acct) else { return back("No such account.") };
        let Some(nsec) = v.export_nsec(acct) else { return back("The signer is locked.") };
        (a.label.clone(), zeroize::Zeroizing::new(nsec))
    };
    tracing::warn!(account = %vault::short(acct), "nsec shown in the GUI");
    html(page(
        "Back up key",
        &format!(
            r#"<section class="card narrow"><h2>Back up {label}</h2>
<p class="muted">This is the account's private key. Anyone who has it is this account. Write it down or put it in a password manager, then leave this page.</p>
<code class="mono wrap secret" id="nsec">{nsec}</code><div class="row"><button type="button" class="copy" data-copy="nsec">Copy</button><a class="button quiet" href="/">Done</a></div></section>"#,
            label = esc(&label),
            nsec = esc(&nsec),
        ),
        None,
    ))
}

async fn account_rename(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let _ = w.shared.vault().as_mut().map(|v| v.rename_account(field(&f, "account"), field(&f, "label")));
    w.shared.bump();
    back("Saved.")
}

async fn account_rotate(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let _ = w.shared.vault().as_mut().map(|v| v.rotate_secret(field(&f, "account")));
    w.shared.bump();
    back("New link made. The old one no longer pairs.")
}

async fn app_update(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let Some(trust) = Trust::parse(field(&f, "trust")) else { return back("Pick a trust level.") };
    let r = w.shared.vault().as_mut().map(|v| v.update_app(field(&f, "account"), field(&f, "client"), field(&f, "name"), trust));
    w.shared.bump();
    match r {
        Some(Ok(())) => back("App saved."),
        _ => back("No such app."),
    }
}

async fn app_revoke(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let r = w.shared.vault().as_mut().map(|v| v.revoke_app(field(&f, "account"), field(&f, "client")));
    w.shared.drop_pending(field(&f, "account"), Some(field(&f, "client")));
    w.shared.bump();
    match r {
        Some(Ok(())) => back("App removed. It must pair again with a fresh link."),
        _ => back("No such app."),
    }
}

async fn pending_approve(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let shared = w.shared.clone();
    let id = field(&f, "id").to_string();
    let ok = tokio::task::spawn_blocking(move || shared.approve(&id)).await.unwrap_or(false);
    back(if ok { "Approved and sent." } else { "That request is gone (answered or expired)." })
}

async fn pending_deny(State(w): Ctx, headers: HeaderMap, Form(f): Fields) -> Response {
    if !w.authorized(&headers, &f) {
        return back("Log in first.");
    }
    let shared = w.shared.clone();
    let id = field(&f, "id").to_string();
    let ok = tokio::task::spawn_blocking(move || shared.deny(&id)).await.unwrap_or(false);
    back(if ok { "Denied. The app was told no." } else { "That request is gone (answered or expired)." })
}

async fn api_version(State(w): Ctx, headers: HeaderMap) -> Response {
    if w.session(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    harden(w.shared.version.load(std::sync::atomic::Ordering::Relaxed).to_string().into_response())
}

/// The dashboard's data as JSON, for scripts on the same host. Holds the
/// pairing links, so it needs a session like the page.
async fn api_state(State(w): Ctx, headers: HeaderMap) -> Response {
    if w.session(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let node = w.shared.node.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let v = w.shared.vault();
    let Some(v) = v.as_ref() else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let accounts: Vec<_> = v
        .accounts()
        .iter()
        .map(|a| {
            serde_json::json!({
                "pubkey": a.pubkey, "label": a.label,
                "link": link::bunker(&a.pubkey, &node.npub, &node.advertise, &a.secret),
            })
        })
        .collect();
    let apps: Vec<_> =
        v.apps().iter().map(|a| serde_json::json!({"account": a.account, "client": a.client, "name": a.name, "trust": a.trust.as_str()})).collect();
    let pending: Vec<_> = w
        .shared
        .pending_list()
        .into_iter()
        .map(|p| serde_json::json!({"id": p.0, "account": p.1, "client": p.2, "method": p.3, "preview": p.4}))
        .collect();
    let c = w.shared.door.counters();
    let body = serde_json::json!({
        "unlocked": v.is_unlocked(), "node": node.npub, "udp_port": node.udp_port, "advertise": node.advertise,
        "accounts": accounts, "apps": apps, "pending": pending,
        "door": {"connections": c.connections, "taken": c.taken, "refused": c.refused, "held": c.held},
    });
    harden(([(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response())
}

// MARK: - pages

async fn index(State(w): Ctx, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let flash = q.get("m").map(|m| format!(r#"<p class="flash">{}</p>"#, esc(&m.chars().take(200).collect::<String>()))).unwrap_or_default();
    let (exists, unlocked) = {
        let v = w.shared.vault();
        (v.is_some(), v.as_ref().is_some_and(Vault::is_unlocked))
    };
    if !exists {
        return html(page(
            "Set up",
            &format!(
                r#"{flash}<section class="card narrow"><h2>Set up this signer</h2>
<p class="muted">Choose the admin password. It also seals every account key on disk, so it cannot be recovered: keep it somewhere safe.</p>
<form method="post" action="/setup" class="stack">
<label>Setup token<input name="token" autocomplete="off" required autofocus placeholder="From the container log: docker logs …"></label>
<label>Password<input type="password" name="password" minlength="{MIN_PASSWORD}" autocomplete="new-password" required></label>
<label>Same again<input type="password" name="password2" minlength="{MIN_PASSWORD}" autocomplete="new-password" required></label>
<button>Set password</button></form></section>"#
            ),
            None,
        ));
    }
    let Some(csrf) = w.session(&headers).filter(|_| unlocked) else {
        let note = if unlocked {
            "The signer is running. Log in to manage it."
        } else {
            "The signer is locked: account keys stay sealed and nothing is signed until you log in."
        };
        return html(page(
            "Log in",
            &format!(
                r#"{flash}<section class="card narrow"><h2>Log in</h2><p class="muted">{note}</p>
<form method="post" action="/login" class="stack">
<label>Password<input type="password" name="password" autocomplete="current-password" required autofocus></label>
<button>Log in</button></form></section>"#
            ),
            None,
        ));
    };
    html(page("Signer", &format!("{flash}{}", dashboard(&w.shared, &csrf)), Some(&csrf)))
}

fn page(title: &str, body: &str, csrf: Option<&str>) -> String {
    let actions = csrf
        .map(|c| {
            format!(
                r#"<form method="post" action="/lock"><input type="hidden" name="csrf" value="{c}"><button class="quiet" title="Forget the key: nothing is signed until someone logs in">Lock</button></form>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{c}"><button class="quiet">Log out</button></form>"#
            )
        })
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{} · FIPS Signer</title><link rel="stylesheet" href="/app.css"><script src="/app.js" defer></script></head>
<body><header><div class="brand"><span class="mark"></span>FIPS Signer</div><nav>{actions}</nav></header><main>{body}</main>
<footer>NIP-46 over FIPS only. No relays.</footer></body></html>"#,
        esc(title)
    )
}

fn ago(t: u64) -> String {
    let d = vault::now().saturating_sub(t);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86399 => format!("{} h ago", d / 3600),
        _ => format!("{} d ago", d / 86400),
    }
}

fn npub(hex: &str) -> String {
    PublicKey::from_hex(hex).ok().and_then(|p| p.to_bech32().ok()).unwrap_or_else(|| hex.to_string())
}

fn short_npub(hex: &str) -> String {
    let n = npub(hex);
    if n.len() > 20 { format!("{}…{}", &n[..12], &n[n.len() - 6..]) } else { n }
}

fn qr_svg(text: &str) -> String {
    use qrcode::render::svg;
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else { return String::new() };
    let svg = code
        .render::<svg::Color>()
        .min_dimensions(176, 176)
        .quiet_zone(true)
        .dark_color(svg::Color("#0b0d10"))
        .light_color(svg::Color("#ffffff"))
        .build();
    // Drop the XML declaration: it is inline in the page.
    match svg.find("<svg") {
        Some(i) => svg[i..].to_string(),
        None => String::new(),
    }
}

fn dashboard(shared: &Shared, csrf: &str) -> String {
    let node = shared.node.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let v = shared.vault();
    let Some(v) = v.as_ref() else { return String::new() };
    let hidden = format!(r#"<input type="hidden" name="csrf" value="{csrf}">"#);
    let label_of = |pk: &str| v.account(pk).map(|a| a.label.clone()).unwrap_or_else(|| short_npub(pk));
    let app_name = |acct: &str, client: &str| v.app(acct, client).map(|a| a.name.clone()).unwrap_or_else(|| format!("App {}", vault::short(client)));
    let mut out = String::new();

    // Waiting for you.
    let pending = shared.pending_list();
    if !pending.is_empty() {
        out.push_str(&format!(r#"<section><h2>Waiting for you <span class="count">{}</span></h2><div class="list">"#, pending.len()));
        for (id, acct, client, _method, preview, at) in &pending {
            out.push_str(&format!(
                r#"<div class="card ask"><div class="ask-text"><div class="who"><b>{}</b> asks for <b>{}</b></div><div class="what">{}</div><div class="muted small">{}</div></div>
<div class="ask-actions"><form method="post" action="/pending/deny">{hidden}<input type="hidden" name="id" value="{id}"><button class="quiet">Deny</button></form>
<form method="post" action="/pending/approve">{hidden}<input type="hidden" name="id" value="{id}"><button>Approve</button></form></div></div>"#,
                esc(&app_name(acct, client)),
                esc(&label_of(acct)),
                esc(preview),
                ago(*at)
            ));
        }
        out.push_str("</div></section>");
    }

    // Accounts.
    out.push_str(r#"<section><h2>Accounts</h2><div class="list">"#);
    if v.accounts().is_empty() {
        out.push_str(r#"<p class="muted">No accounts yet. Add an nsec below, or make a new key.</p>"#);
    }
    for a in v.accounts() {
        let link = link::bunker(&a.pubkey, &node.npub, &node.advertise, &a.secret);
        let link_html = match &link {
            Some(l) => format!(
                r#"<div class="link"><div class="qr">{}</div><div class="link-text"><div class="muted small">Sign-in link · works once, then a new one appears</div>
<code class="mono wrap" id="l-{pk}">{l}</code><div class="row"><button type="button" class="copy" data-copy="l-{pk}">Copy link</button>
<form method="post" action="/accounts/rotate">{hidden}<input type="hidden" name="account" value="{pk}"><button class="quiet">New link</button></form></div></div></div>"#,
                qr_svg(l),
                pk = esc(&a.pubkey),
                l = esc(l),
            ),
            None => r#"<p class="warn">No link yet: set <code>SIGNER_ADVERTISE</code> to the address apps dial (host:port), then restart.</p>"#
                .to_string(),
        };
        let apps: Vec<_> = v.apps().iter().filter(|x| x.account == a.pubkey).collect();
        let mut apps_html = String::new();
        if apps.is_empty() {
            apps_html.push_str(r#"<p class="muted small">No apps paired yet. Open the link in an app (Nostr Vault: Sign in → Signer).</p>"#);
        }
        for app in apps {
            let sel = |t: Trust| if app.trust == t { " selected" } else { "" };
            apps_html.push_str(&format!(
                r#"<div class="app"><form method="post" action="/apps/update" class="app-form">{hidden}<input type="hidden" name="account" value="{acct}"><input type="hidden" name="client" value="{client}">
<input name="name" value="{name}" aria-label="App name" maxlength="60"><select name="trust" aria-label="Trust">
<option value="full"{f}>Sign anything</option><option value="medium"{m}>Posts only, ask the rest</option><option value="ask"{k}>Ask every time</option></select>
<span class="muted small">{used}</span><button class="quiet">Save</button></form>
<form method="post" action="/apps/revoke">{hidden}<input type="hidden" name="account" value="{acct}"><input type="hidden" name="client" value="{client}"><button class="danger quiet">Remove</button></form></div>"#,
                acct = esc(&app.account),
                client = esc(&app.client),
                name = esc(&app.name),
                f = sel(Trust::Full),
                m = sel(Trust::Medium),
                k = sel(Trust::Ask),
                used = esc(&format!("used {}", ago(app.last_used))),
            ));
        }
        out.push_str(&format!(
            r#"<article class="card account"><div class="account-head"><div><h3>{label}</h3><code class="mono muted small" id="n-{pk}">{npub}</code>
<button type="button" class="copy link-btn" data-copy="n-{pk}">Copy npub</button></div></div>
{link_html}<h4>Apps</h4>{apps_html}
<details><summary>Rename, back up or remove</summary><div class="stack">
<form method="post" action="/accounts/rename" class="row">{hidden}<input type="hidden" name="account" value="{pk}"><input name="label" value="{label}" maxlength="60" aria-label="Name"><button class="quiet">Rename</button></form>
<form method="post" action="/accounts/export" class="row">{hidden}<input type="hidden" name="account" value="{pk}"><input type="password" name="password" placeholder="Admin password" autocomplete="current-password" aria-label="Admin password" required><button class="quiet">Back up key</button></form>
<form method="post" action="/accounts/remove" class="row">{hidden}<input type="hidden" name="account" value="{pk}"><input name="confirm" placeholder="Type delete" autocomplete="off" aria-label="Type delete to confirm" required><button class="danger">Remove</button></form>
<p class="muted small">Removing deletes the key from this signer. Back it up first if this is its only copy.</p>
</div></details></article>"#,
            label = esc(&a.label),
            pk = esc(&a.pubkey),
            npub = esc(&npub(&a.pubkey)),
        ));
    }
    out.push_str(&format!(
        r#"<article class="card"><h3>Add an account</h3><form method="post" action="/accounts/add" class="stack">{hidden}
<label>Name<input name="label" maxlength="60" placeholder="e.g. Personal"></label>
<label>nsec<input type="password" name="nsec" autocomplete="off" placeholder="Leave empty to make a new key"></label>
<p class="muted small">The key is sealed with your password before it is written. It never goes over the mesh.</p>
<button>Add account</button></form></article></div></section>"#
    ));

    // This signer.
    let c = shared.door.counters();
    let addrs = if node.advertise.is_empty() { "<span class=\"warn\">none set</span>".to_string() } else { esc(&node.advertise.join(", ")) };
    let state = match &node.error {
        Some(e) => format!(r#"<span class="pill bad">Mesh stopped</span> <span class="muted small">{}</span>"#, esc(e)),
        None => r#"<span class="pill ok">Mesh up · no relays</span>"#.to_string(),
    };
    out.push_str(&format!(
        r#"<section><h2>This signer</h2><div class="card"><dl class="facts">
<dt>Status</dt><dd>{state}</dd>
<dt>Mesh node</dt><dd><code class="mono small wrap">{npub}</code><div class="muted small">Its own key, never an account key.</div></dd>
<dt>UDP port</dt><dd>{port}</dd><dt>Apps dial</dt><dd>{addrs}</dd>
<dt>Linked now</dt><dd>{peers} node(s), {conns} door connection(s)</dd>
<dt>Requests</dt><dd>{taken} taken, {refused} refused</dd></dl></div></section>"#,
        npub = esc(&node.npub),
        port = node.udp_port,
        peers = crate::node::peer_count(),
        conns = c.connections,
        taken = c.taken,
        refused = c.refused,
    ));

    // Activity.
    let act = shared.activity.lock().unwrap_or_else(|e| e.into_inner()).clone();
    out.push_str(r#"<section><h2>Activity</h2><div class="card"><table><thead><tr><th>When</th><th>Account</th><th>App</th><th>Asked for</th><th>Result</th></tr></thead><tbody>"#);
    if act.is_empty() {
        out.push_str(r#"<tr><td colspan="5" class="muted">Nothing yet. Kept in memory only.</td></tr>"#);
    }
    for e in act.iter().take(50) {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            ago(e.at),
            esc(&label_of(&e.account)),
            esc(&app_name(&e.account, &e.client)),
            esc(&e.method),
            esc(&e.outcome)
        ));
    }
    out.push_str("</tbody></table></div></section>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert!(host_allowed("127.0.0.1:8046", &[]));
        assert!(host_allowed("localhost:9999", &[]));
        assert!(host_allowed("[::1]:8046", &[]));
        assert!(host_allowed("127.0.0.1", &[]));
        assert!(!host_allowed("evil.example:8046", &[]), "rebinding name");
        assert!(!host_allowed("127.0.0.1.evil.example", &[]));
        assert!(!host_allowed("", &[]));
        assert!(host_allowed("signer.lan:8046", &["signer.lan:8046".into()]));
    }

    #[test]
    fn origins() {
        let mk = |pairs: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
            }
            h
        };
        assert!(same_origin(&mk(&[("origin", "http://127.0.0.1:8046")]), "127.0.0.1:8046"));
        assert!(!same_origin(&mk(&[("origin", "https://evil.example")]), "127.0.0.1:8046"));
        assert!(!same_origin(&mk(&[("origin", "null")]), "127.0.0.1:8046"));
        assert!(!same_origin(&mk(&[("sec-fetch-site", "cross-site")]), "127.0.0.1:8046"));
        assert!(same_origin(&mk(&[]), "127.0.0.1:8046"), "curl on the host");
    }

    fn web_with_vault() -> (tempfile::TempDir, Arc<Web>) {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::create(dir.path(), "right password!").unwrap();
        let shared = Arc::new(Shared::new(dir.path().to_path_buf(), Some(v)));
        let web = Arc::new(Web {
            shared,
            sessions: Mutex::new(HashMap::new()),
            fails: Mutex::new(Vec::new()),
            setup_token: Mutex::new(None),
            argon: tokio::sync::Semaphore::new(1),
            hosts: Vec::new(),
        });
        (dir, web)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_wrong_logins_cannot_beat_the_throttle() {
        let (_d, web) = web_with_vault();
        let tries: Vec<_> = (0..12)
            .map(|_| {
                let w = web.clone();
                tokio::spawn(async move { w.check_password("wrong".into()).await.err() })
            })
            .collect();
        let mut wrong = 0;
        let mut throttled = 0;
        for t in tries {
            match t.await.unwrap() {
                Some("Wrong password.") => wrong += 1,
                Some("Too many tries. Wait a minute.") => throttled += 1,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!((wrong, throttled), (MAX_FAILS_PER_MIN, 12 - MAX_FAILS_PER_MIN));
    }

    #[tokio::test]
    async fn right_password_gives_its_slot_back() {
        let (_d, web) = web_with_vault();
        for _ in 0..(MAX_FAILS_PER_MIN + 2) {
            assert!(web.check_password("right password!".into()).await.is_ok());
        }
    }
}

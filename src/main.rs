use axum::{Router, body::{Body, Bytes}, extract::{ConnectInfo, Request}, http::{HeaderMap, HeaderValue, Method, StatusCode}, response::Response};
use base64::{Engine, engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{client::legacy::{Client, connect::HttpConnector}, rt::TokioExecutor};
use regex::Regex;
use rusqlite::{Connection, params, types::ValueRef};
use serde_json::{Value, json};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, error::Error, net::{IpAddr, SocketAddr}, os::unix::fs::{DirBuilderExt, PermissionsExt}, sync::{Arc, LazyLock, Mutex, MutexGuard}, time::{Duration, SystemTime, UNIX_EPOCH}};
use subtle::ConstantTimeEq;
use url::Url;
use webauthn_rs::prelude::{AuthenticationResult, DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Uuid, Webauthn, WebauthnBuilder};

type Res<T = Response> = Result<T, Box<dyn Error + Send + Sync>>;

const FRAME_CSP: &str = "default-src 'none'; connect-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; form-action 'none'; base-uri 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; manifest-src 'none'; sandbox allow-scripts";
const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const BLOCKED_REQUEST: [&str; 19] = ["host", "cookie", "connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer", "proxy-authorization", "proxy-connection", "keep-alive", "expect", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "x-gateway-user", "x-gateway-assertion"];
const BLOCKED_RESPONSE: [&str; 8] = ["set-cookie", "connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "trailer", "te"];
const AUTH_PATHS: [&str; 6] = ["/auth/invite", "/auth/register/options", "/auth/register/verify", "/auth/login/options", "/auth/login/verify", "/auth/logout"];
const MAX_BODY: usize = 20 << 20;
const MAX_RESPONSE: usize = 64 << 20;
const TICKET: &str = "__gw_ticket";
const COOKIE: &str = "__Host-gw_session";
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const TICKET_MS: i64 = 30_000;
const CHALLENGE_MS: i64 = 60_000;
const INVITE_MS: i64 = 900_000;
const IDLE_MS: i64 = 900_000;
const SESSION_MS: i64 = 43_200_000;
const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, disabled_at INTEGER);
CREATE TABLE IF NOT EXISTS access (user_id TEXT NOT NULL REFERENCES users(id), service TEXT NOT NULL, PRIMARY KEY (user_id, service));
CREATE TABLE IF NOT EXISTS invites (id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, code_hash TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id), expires INTEGER NOT NULL, used_at INTEGER, attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), public_key BLOB NOT NULL, counter INTEGER NOT NULL, aaguid TEXT NOT NULL, fmt TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER, revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, challenge TEXT NOT NULL, kind TEXT NOT NULL, invite_id TEXT, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (at INTEGER NOT NULL, event TEXT NOT NULL, user_id TEXT, detail TEXT, ip TEXT);
CREATE TABLE IF NOT EXISTS cookie_jars (session_hash TEXT NOT NULL REFERENCES sessions(hash) ON DELETE CASCADE, service TEXT NOT NULL, cookies TEXT NOT NULL, PRIMARY KEY (session_hash, service));";

static SHIM: &str = include_str!("frame-shim.js");
static SHELL: &str = include_str!("shell.html");
static LOGIN: &str = include_str!("login.html");
static REGISTER: &str = include_str!("register.html");
static RE: LazyLock<[Regex; 5]> = LazyLock::new(|| [r"(?:^|;\s*)__Host-gw_session=([A-Za-z0-9_-]{43})(?:;|$)", r"^/s/([a-z0-9-]+)/(gw)?$", r#""([^"]*)";\s*v="(\d+)""#, r"(?i)chromium|chrome|edge", r"^[a-z0-9-]+$"].map(|r| Regex::new(r).unwrap()));
static HEAD: LazyLock<[regex::bytes::Regex; 2]> = LazyLock::new(|| [r"(?i)<head\b[^>]*>", r"(?i-u)^(?:\xEF\xBB\xBF)?\s*<!doctype[^>]*>"].map(|r| regex::bytes::Regex::new(r).unwrap()));

struct Service { origin: String, base: Url, host: String, sso_key: Option<Vec<u8>> }
struct Ticket { service: String, user: String, sid: String, expires: i64 }
type Cookie = (String, String, String, Option<i64>);
type CredentialRow = (String, String, Vec<u8>, Option<i64>, Option<i64>);
struct User { id: String, name: String, sid: String }
struct Invite { id: String, user_id: String, name: String, code_hash: String }
struct App { db: Mutex<Connection>, wa: Webauthn, services: HashMap<String, Service>, tickets: Mutex<HashMap<String, Ticket>>, rate: Mutex<HashMap<String, (i64, u32)>>, rate_limit: u32, min_chromium: u64, client: Client<HttpConnector, Full<Bytes>>, boot: String }

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> { mutex.lock().unwrap_or_else(|e| e.into_inner()) }
fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64 }
fn sha256(value: &str) -> String { hex::encode(Sha256::digest(value)) }
fn token() -> String { B64URL.encode(rand::random::<[u8; 32]>()) }
fn nonce() -> String { B64.encode(rand::random::<[u8; 16]>()) }
fn esc(value: &str) -> String { value.chars().map(|c| if "&<>\"'".contains(c) { format!("&#{};", c as u32) } else { c.to_string() }).collect() }
fn host_of(url: &Url) -> String { format!("{}{}", url.host_str().unwrap_or(""), url.port().map(|p| format!(":{p}")).unwrap_or_default()) }
fn valid_path(path: &str) -> bool { path.len() <= 8192 && path.starts_with('/') && !path.starts_with("//") && !path.chars().any(|c| c == '\\' || c <= ' ' || c >= '\u{7f}') }
fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> { headers.get(name).and_then(|v| v.to_str().ok()) }
fn client_ip(peer: SocketAddr, headers: &HeaderMap) -> String {
    let forwarded = headers.get_all("x-forwarded-for").iter().next_back().and_then(|v| v.to_str().ok()?.rsplit(',').next()?.trim().parse::<IpAddr>().ok());
    forwarded.filter(|_| peer.ip().is_loopback()).unwrap_or(peer.ip()).to_string()
}
fn path_matches(cookie: &str, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or("/");
    path == cookie || path.starts_with(cookie) && (cookie.ends_with('/') || path[cookie.len()..].starts_with('/'))
}
fn parse_set_cookie(set: &str, path: &str) -> Option<Cookie> {
    let mut parts = set.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() { return None; }
    let request = path.split('?').next().unwrap_or("/");
    let mut cookie_path = request.rfind('/').filter(|&i| i > 0).map_or("/".to_string(), |i| request[..i].to_string());
    let (mut expires, mut max_age) = (None, None);
    for attr in parts {
        let (key, value) = attr.split_once('=').map_or((attr, ""), |(k, v)| (k, v.trim()));
        match key.trim().to_ascii_lowercase().as_str() {
            "path" if value.starts_with('/') => cookie_path = value.into(),
            "expires" => expires = httpdate::parse_http_date(value).ok().map(|t| t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            "max-age" => max_age = value.parse::<i64>().ok().map(|s| now().saturating_add(s.saturating_mul(1000))),
            _ => {}
        }
    }
    Some((name.into(), cookie_path, value.trim().into(), max_age.or(expires)))
}
fn load_jar(db: &Connection, sid: &str, service: &str) -> Vec<Cookie> {
    let stored = db.query_row("SELECT cookies FROM cookie_jars WHERE session_hash = ? AND service = ?", [sid, service], |r| r.get::<_, String>(0)).ok();
    let mut jar: Vec<Cookie> = stored.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    jar.retain(|c| c.3.is_none_or(|e| e > now()));
    jar
}
fn csp(nonce: &str, frame: &str) -> String { format!("default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; {frame}base-uri 'none'; form-action 'none'; frame-ancestors 'none'") }

fn reply(status: u16, headers: &[(&str, &str)], body: impl Into<Body>) -> Response {
    let mut response = Response::builder().status(status);
    for (name, value) in headers { response = response.header(*name, *value); }
    response.body(body.into()).unwrap()
}
fn json_reply(status: u16, body: Value, cookie: Option<String>) -> Res {
    let mut response = reply(status, &[("content-type", "application/json"), ("cache-control", "no-store")], body.to_string());
    if let Some(cookie) = cookie { response.headers_mut().insert("set-cookie", cookie.parse()?); }
    Ok(response)
}
fn page(html: &str) -> Response {
    let n = nonce();
    reply(200, &[("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store"), ("content-security-policy", &csp(&n, ""))], html.replace("{{NONCE}}", &n))
}
fn session_cookie(value: &str, max_age: i64) -> String { format!("{COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age}") }

fn log(db: &Connection, event: &str, user: Option<&str>, detail: Option<&str>, ip: Option<&str>) {
    let _ = db.execute("INSERT INTO audit (at, event, user_id, detail, ip) VALUES (?, ?, ?, ?, ?)", params![now(), event, user, detail, ip]);
}

fn rows(db: &Connection, sql: &str) -> Res<Vec<Value>> {
    let mut statement = db.prepare(sql)?;
    let names: Vec<String> = statement.column_names().into_iter().map(String::from).collect();
    let rows = statement.query_map([], |row| Ok(Value::Object(names.iter().enumerate().map(|(i, name)| (name.clone(), match row.get_ref(i).unwrap() {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(n) => n.into(),
        ValueRef::Real(n) => n.into(),
        ValueRef::Text(t) | ValueRef::Blob(t) => String::from_utf8_lossy(t).into(),
    })).collect())))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn open_db(path: &str) -> Res<Connection> {
    let file = path != ":memory:";
    if let Some(dir) = std::path::Path::new(path).parent().filter(|d| file && !d.as_os_str().is_empty()) { std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?; }
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.execute_batch(SCHEMA)?;
    if file { std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?; }
    Ok(db)
}

fn check_sandbox_origin(name: &str, origin: &str, public: &Url) -> Res<()> {
    let url = Url::parse(origin)?;
    let loopback = |u: &Url| matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let problem = if url.origin().ascii_serialization() != origin { "sandboxOrigin must be a bare origin like https://sandbox.example.com" }
        else if url.origin() == public.origin() { "sandboxOrigin must differ from the public origin" }
        else if public.scheme() == "https" && url.scheme() != "https" { "sandboxOrigin must be https when the public origin is" }
        else if !loopback(public) && loopback(&url) { "sandboxOrigin is loopback, so remote browsers cannot load the app; set a public sandbox origin" }
        else { return Ok(()) };
    Err(format!("{name}: {problem}").into())
}

fn chromium_major(sec_ch_ua: Option<&str>) -> Option<u64> {
    RE[2].captures_iter(sec_ch_ua?).filter(|c| RE[3].is_match(&c[1])).filter_map(|c| c[2].parse().ok()).max()
}

fn active_invite(db: &Connection, token: &Value) -> Option<Invite> {
    let token = token.as_str().filter(|t| t.len() <= 256)?;
    let (id, user_id, name, code_hash, used, disabled, expires, attempts): (String, String, String, String, Option<i64>, Option<i64>, i64, i64) = db.query_row(
        "SELECT i.id, i.user_id, u.name, i.code_hash, i.used_at, u.disabled_at, i.expires, i.attempts FROM invites i JOIN users u ON u.id = i.user_id WHERE i.token_hash = ?",
        [sha256(token)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))).ok()?;
    (used.is_none() && disabled.is_none() && expires >= now() && attempts < 5).then_some(Invite { id, user_id, name, code_hash })
}

fn new_challenge(db: &Connection, state: String, kind: &str, invite: Option<&str>) -> Res<String> {
    db.execute("DELETE FROM challenges WHERE expires < ?", [now()])?;
    let id = token();
    db.execute("INSERT INTO challenges (id, challenge, kind, invite_id, expires) VALUES (?, ?, ?, ?, ?)", params![id, state, kind, invite, now() + CHALLENGE_MS])?;
    Ok(id)
}

fn take_challenge(db: &Connection, id: &Value, kind: &str) -> Option<(String, Option<String>)> {
    let id = id.as_str()?;
    let row = db.query_row("SELECT challenge, invite_id FROM challenges WHERE id = ? AND kind = ? AND expires >= ?", params![id, kind, now()], |r| Ok((r.get(0)?, r.get(1)?))).ok();
    let _ = db.execute("DELETE FROM challenges WHERE id = ?", [id]);
    row
}

impl App {
    fn check(&self, headers: &HeaderMap, ip: &str) -> Option<User> {
        self.session(sha256(RE[0].captures(header(headers, "cookie")?)?.get(1)?.as_str()), ip)
    }

    fn session(&self, hash: String, ip: &str) -> Option<User> {
        let db = lock(&self.db);
        let (id, name, created, seen, disabled): (String, String, i64, i64, Option<i64>) = db.query_row(
            "SELECT s.user_id, u.name, s.created, s.last_seen, u.disabled_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash = ?",
            [&hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).ok()?;
        if disabled.is_some() || now() - seen > IDLE_MS || now() - created > SESSION_MS {
            let _ = db.execute("DELETE FROM sessions WHERE hash = ?", [&hash]);
            log(&db, "session.expired", Some(&id), None, Some(ip));
            return None;
        }
        db.execute("UPDATE sessions SET last_seen = ? WHERE hash = ?", params![now(), hash]).ok()?;
        Some(User { id, name, sid: hash })
    }

    fn allows(&self, user: &str, service: &str) -> bool {
        lock(&self.db).query_row("SELECT 1 FROM access WHERE user_id = ? AND service = ?", [user, service], |_| Ok(())).is_ok()
    }

    fn limited(&self, ip: &str) -> bool {
        let mut rate = lock(&self.rate);
        if rate.len() > 10_000 { let t = now(); rate.retain(|_, e| t - e.0 <= 60_000); }
        let entry = rate.entry(ip.into()).or_insert((now(), 0));
        if now() - entry.0 > 60_000 { *entry = (now(), 0); }
        entry.1 += 1;
        entry.1 > self.rate_limit
    }

    fn issue_ticket(&self, service: &str, user: &User) -> String {
        let mut tickets = lock(&self.tickets);
        tickets.retain(|_, t| t.expires >= now());
        let value = token();
        tickets.insert(value.clone(), Ticket { service: service.into(), user: user.name.clone(), sid: user.sid.clone(), expires: now() + TICKET_MS });
        value
    }

    fn redeem_ticket(&self, value: Option<String>, service: &str) -> Option<Ticket> {
        let ticket = lock(&self.tickets).remove(&value?)?;
        if ticket.service != service || ticket.expires < now() { return None; }
        let user = self.session(ticket.sid.clone(), "sandbox")?;
        self.allows(&user.id, service).then_some(ticket)
    }

    fn identity(&self, service: &str, user: &str, sid: &str, method: &str, path: &str) -> Vec<(String, String)> {
        let mut headers = vec![("x-gateway-user".into(), user.into())];
        if let Some(key) = &self.services[service].sso_key {
            let mac = |data: String| {
                let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
                mac.update(data.as_bytes());
                B64URL.encode(mac.finalize().into_bytes())
            };
            let (ts, nonce, session) = (now() / 1000, B64URL.encode(rand::random::<[u8; 16]>()), mac(format!("session\n{sid}")));
            let sig = mac(format!("v2\n{service}\n{user}\n{ts}\n{nonce}\n{session}\n{method}\n{path}"));
            headers.push(("x-gateway-assertion".into(), format!("v2.{ts}.{nonce}.{session}.{sig}")));
        }
        headers
    }

    async fn to_machine(&self, service: &str, sid: &str, method: &str, path: &str, headers: Vec<(String, String)>, body: Bytes) -> Res<(StatusCode, HeaderMap, Bytes)> {
        let target = &self.services[service];
        let mut jar = load_jar(&lock(&self.db), sid, service);
        jar.retain(|c| path_matches(&c.1, path));
        jar.sort_by_key(|c| std::cmp::Reverse(c.1.len()));
        let cookie = jar.iter().map(|c| format!("{}={}", c.0, c.2)).collect::<Vec<_>>().join("; ");
        let mut request = hyper::Request::builder().method(method).uri(format!("http://{}{path}", target.host)).header("host", &target.host).header("content-length", body.len());
        for (name, value) in &headers { request = request.header(name, HeaderValue::from_bytes(value.as_bytes())?); }
        if !cookie.is_empty() { request = request.header("cookie", cookie); }
        let request = request.body(Full::new(body))?;
        let (parts, body) = tokio::time::timeout(Duration::from_secs(60), async {
            let (parts, body) = self.client.request(request).await?.into_parts();
            Ok::<_, Box<dyn Error + Send + Sync>>((parts, Limited::new(body, MAX_RESPONSE).collect().await?.to_bytes()))
        }).await??;
        let sets: Vec<Cookie> = parts.headers.get_all("set-cookie").iter().filter_map(|v| parse_set_cookie(&String::from_utf8_lossy(v.as_bytes()), path)).collect();
        if !sets.is_empty() {
            let db = lock(&self.db);
            let mut jar = load_jar(&db, sid, service);
            for set in sets {
                jar.retain(|c| (&c.0, &c.1) != (&set.0, &set.1));
                if set.3.is_none_or(|e| e > now()) { jar.push(set); }
            }
            let _ = if jar.is_empty() { db.execute("DELETE FROM cookie_jars WHERE session_hash = ? AND service = ?", [sid, service]) } else {
                db.execute("INSERT INTO cookie_jars (session_hash, service, cookies) VALUES (?, ?, ?) ON CONFLICT(session_hash, service) DO UPDATE SET cookies = excluded.cookies", [sid, service, &serde_json::to_string(&jar).unwrap_or_default()])
            };
        }
        if std::env::var_os("GW_LOG").is_some() { eprintln!("{method} {path} {} {:?}", parts.status.as_u16(), parts.headers.get("content-type")); }
        Ok((parts.status, parts.headers, body))
    }

    async fn trusted(&self, ip: &str, req: Request) -> Response {
        let (method, path) = (req.method().clone(), req.uri().path().to_string());
        if method == Method::GET && path == "/login" { return page(LOGIN); }
        if method == Method::GET && path == "/register" { return page(REGISTER); }
        if method == Method::POST && AUTH_PATHS.contains(&path.as_str()) { return self.auth(ip, &path, req).await; }
        let Some((name, gw)) = RE[1].captures(&path).map(|c| (c[1].to_string(), c.get(2).is_some())) else { return reply(404, &[], "") };
        if !self.services.contains_key(&name) { return reply(404, &[], ""); }
        let user = self.check(req.headers(), ip);
        if method == Method::GET && !gw { return self.shell(&name, user, &req); }
        if method == Method::POST && gw {
            if header(req.headers(), "sec-fetch-site") != Some("same-origin") || !req.headers().contains_key("x-gw-request") { return reply(403, &[], ""); }
            let Some(user) = user else { return reply(401, &[], "") };
            if !self.allows(&user.id, &name) { return reply(403, &[], ""); }
            return self.proxy(&name, &user, req).await.unwrap_or_else(|_| reply(400, &[], ""));
        }
        reply(405, &[], "")
    }

    fn shell(&self, name: &str, user: Option<User>, req: &Request) -> Response {
        let Some(user) = user else { return reply(302, &[("location", &format!("/login?next={}", url::form_urlencoded::byte_serialize(req.uri().path().as_bytes()).collect::<String>()))], "") };
        if !self.allows(&user.id, name) { return reply(403, &[("content-type", "text/plain")], "You do not have access to this service."); }
        let app = url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes()).find(|(k, _)| k == "app").map_or("/".into(), |(_, v)| v.into_owned());
        if !valid_path(&app) { return reply(400, &[], ""); }
        let n = nonce();
        let major = chromium_major(header(req.headers(), "sec-ch-ua"));
        if major.is_none_or(|m| m < self.min_chromium) {
            let detail = major.map_or("This browser did not identify itself as Chromium-based.".into(), |m| format!("This browser reports Chromium {m}."));
            return reply(403, &[("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store"), ("content-security-policy", &format!("default-src 'none'; style-src 'nonce-{n}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"))], format!(
                r#"<!doctype html><html><head><meta charset="utf-8"><title>Browser not supported</title><style nonce="{n}">body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0f0d;color:#e7efe9;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}main{{max-width:460px;padding:28px 32px;background:#101613;border:1px solid #ffffff1f;border-radius:14px;box-shadow:0 12px 32px #0006}}h1{{margin:0 0 10px;font-size:17px;color:#fca5a5}}p{{margin:0 0 10px;color:#c6d2cb}}b{{color:#fff}}</style></head><body><main><h1>Isolation unavailable on this browser</h1><p>NullEgress requires <b>Chromium {} or newer</b> (Chrome, Edge, or another Chromium browser). Earlier versions are missing a fix for a network-isolation leak, so the gateway will not serve this application to them.</p><p>{detail} Please update your browser and try again.</p></main></body></html>"#,
                self.min_chromium));
        }
        let origin = &self.services[name].origin;
        let frame = format!("{origin}{app}{}{TICKET}={}", if app.contains('?') { '&' } else { '?' }, self.issue_ticket(name, &user));
        reply(200, &[("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store"), ("content-security-policy", &csp(&n, &format!("frame-src {origin}; ")))],
            SHELL.replace("{{NONCE}}", &n).replace("{{SERVICE}}", &esc(name)).replace("{{USER}}", &esc(&user.name)).replace("{{FRAME_SRC}}", &esc(&frame)))
    }

    async fn proxy(&self, name: &str, user: &User, req: Request) -> Res {
        let meta: Value = serde_json::from_slice(&B64.decode(req.headers()["x-gw-request"].as_bytes())?)?;
        let method = meta["method"].as_str().filter(|m| METHODS.contains(m)).ok_or("method")?;
        let path = meta["path"].as_str().filter(|p| valid_path(p)).ok_or("path")?;
        let mut headers = vec![];
        for (name, value) in meta["headers"].as_object().ok_or("headers")? {
            let (name, value) = (name.to_lowercase(), value.as_str().ok_or("header")?);
            if !RE[4].is_match(&name) || value.contains(['\r', '\n']) { return Err("header".into()); }
            if !BLOCKED_REQUEST.contains(&name.as_str()) { headers.push((name, value.to_string())); }
        }
        headers.extend(self.identity(name, &user.name, &user.sid, method, path));
        let body = Limited::new(req.into_body(), MAX_BODY).collect().await?.to_bytes();
        let Ok((status, response, body)) = self.to_machine(name, &user.sid, method, path, headers, body).await else { return Ok(reply(502, &[], "")) };
        let safe: serde_json::Map<_, _> = response.keys().filter(|k| !BLOCKED_RESPONSE.contains(&k.as_str()))
            .map(|k| (k.to_string(), response.get_all(k).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect::<Vec<_>>().join(", ").into())).collect();
        let meta = B64.encode(json!({ "status": status.as_u16(), "statusText": status.canonical_reason().unwrap_or(""), "headers": safe }).to_string());
        Ok(reply(200, &[("content-type", "application/octet-stream"), ("cache-control", "no-store"), ("x-gw-response", &meta)], body))
    }

    async fn sandbox(&self, name: &str, req: Request) -> Response {
        let headers = [("cache-control", "no-store"), ("x-content-type-options", "nosniff"), ("connection-allowlist", "()"), ("content-security-policy", FRAME_CSP)];
        let raw = req.uri().path_and_query().map_or("/", |p| p.as_str());
        if req.method() != Method::GET || !valid_path(raw) { return reply(404, &headers, ""); }
        let url = Url::parse(&format!("http://x{raw}")).unwrap();
        let Some(ticket) = self.redeem_ticket(url.query_pairs().find(|(k, _)| k == TICKET).map(|(_, v)| v.into_owned()), name) else { return reply(403, &headers, "") };
        let rest: Vec<_> = url.query_pairs().filter(|(k, _)| k != TICKET).collect();
        let mut path = url.path().to_string();
        if !rest.is_empty() { path = format!("{path}?{}", url::form_urlencoded::Serializer::new(String::new()).extend_pairs(rest).finish()); }
        match self.follow(name, &ticket, path).await {
            Ok((status, backend, body)) => {
                let kind = header(&backend, "content-type").unwrap_or("text/html; charset=utf-8");
                let status = if status.is_redirection() { 502 } else { status.as_u16() };
                let body = if kind.to_ascii_lowercase().starts_with("text/html") {
                    let at = HEAD[0].find(&body).or_else(|| HEAD[1].find(&body)).map_or(0, |m| m.end());
                    [&body[..at], self.boot.as_bytes(), &body[at..]].concat()
                } else { body.to_vec() };
                let mut response = reply(status, &headers, body);
                if let Ok(kind) = kind.parse() { response.headers_mut().insert("content-type", kind); }
                response
            }
            Err(_) => reply(502, &headers, ""),
        }
    }

    async fn follow(&self, name: &str, ticket: &Ticket, mut path: String) -> Res<(StatusCode, HeaderMap, Bytes)> {
        let base = &self.services[name].base;
        for hop in 0.. {
            let reply = self.to_machine(name, &ticket.sid, "GET", &path, self.identity(name, &ticket.user, &ticket.sid, "GET", &path), Bytes::new()).await?;
            let next = header(&reply.1, "location").and_then(|l| base.join(l).ok()).filter(|_| reply.0.is_redirection() && hop < 5);
            let Some(next) = next.filter(|n| host_of(n) == host_of(base)) else { return Ok(reply) };
            let next = format!("{}{}", next.path(), next.query().map(|q| format!("?{q}")).unwrap_or_default());
            if !valid_path(&next) { return Ok(reply); }
            path = next;
        }
        unreachable!()
    }

    async fn auth(&self, ip: &str, path: &str, req: Request) -> Response {
        let (parts, body) = req.into_parts();
        let json_type = header(&parts.headers, "content-type").is_some_and(|t| t.starts_with("application/json"));
        let result = if header(&parts.headers, "sec-fetch-site") != Some("same-origin") || !json_type { json_reply(403, json!({ "error": "Forbidden" }), None) }
            else if self.limited(ip) {
                log(&lock(&self.db), "rate_limited", None, Some(path), Some(ip));
                json_reply(429, json!({ "error": "Too many attempts. Wait a minute." }), None)
            } else {
                match Limited::new(body, 64 * 1024).collect().await { Ok(body) => self.auth_route(ip, path, &parts.headers, &body.to_bytes()), Err(e) => Err(e) }
            };
        result.unwrap_or_else(|_| json_reply(400, json!({ "error": "Invalid request." }), None).unwrap())
    }

    fn auth_route(&self, ip: &str, path: &str, headers: &HeaderMap, body: &[u8]) -> Res {
        if path == "/auth/logout" {
            if let Some(session) = self.check(headers, ip) {
                let db = lock(&self.db);
                db.execute("DELETE FROM sessions WHERE hash = ?", [&session.sid])?;
                log(&db, "logout", Some(&session.id), None, Some(ip));
            }
            return json_reply(200, json!({ "ok": true }), Some(session_cookie("", 0)));
        }
        let db = lock(&self.db);
        let input = || serde_json::from_slice::<Value>(body);
        let invalid = || json_reply(404, json!({ "error": "This invite is not valid." }), None);
        let audit = |event: &str, user: Option<&str>, detail: &str| log(&db, event, user, Some(detail), Some(ip));
        match path {
            "/auth/invite" => {
                let Some(invite) = active_invite(&db, &input()?["token"]) else { return invalid() };
                let services: Vec<String> = db.prepare("SELECT service FROM access WHERE user_id = ?")?.query_map([&invite.user_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
                json_reply(200, json!({ "name": invite.name, "services": services }), None)
            }
            "/auth/register/options" => {
                let Some(invite) = active_invite(&db, &input()?["token"]) else { return invalid() };
                let existing: Vec<String> = db.prepare("SELECT id FROM credentials WHERE user_id = ? AND revoked_at IS NULL")?.query_map([&invite.user_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
                let exclude = existing.iter().filter_map(|id| B64URL.decode(id).ok()).collect();
                let (challenge, state) = self.wa.start_passkey_registration(Uuid::parse_str(&invite.user_id)?, &invite.name, &invite.name, Some(exclude))?;
                let mut options = serde_json::to_value(&challenge.public_key)?;
                options["authenticatorSelection"]["residentKey"] = "required".into();
                options["authenticatorSelection"]["requireResidentKey"] = true.into();
                json_reply(200, json!({ "challengeId": new_challenge(&db, serde_json::to_string(&state)?, "register", Some(&invite.id))?, "options": options }), None)
            }
            "/auth/register/verify" => {
                let input = input()?;
                let Some(invite) = active_invite(&db, &input["token"]) else { return invalid() };
                db.execute("UPDATE invites SET attempts = attempts + 1 WHERE id = ?", [&invite.id])?;
                if !input["code"].as_str().is_some_and(|c| sha256(&c.trim().to_uppercase()).as_bytes().ct_eq(invite.code_hash.as_bytes()).into()) {
                    log(&db, "invite.bad_code", Some(&invite.user_id), None, Some(ip));
                    return json_reply(403, json!({ "error": "The confirmation code is wrong." }), None);
                }
                let Some((state, _)) = take_challenge(&db, &input["challengeId"], "register").filter(|c| c.1.as_deref() == Some(&invite.id)) else {
                    return json_reply(400, json!({ "error": "This request expired. Try again." }), None);
                };
                let state: PasskeyRegistration = serde_json::from_str(&state)?;
                let verified = serde_json::from_value::<RegisterPublicKeyCredential>(input["response"].clone()).map_err(|e| e.to_string())
                    .and_then(|response| self.wa.finish_passkey_registration(&response, &state).map_err(|e| e.to_string()));
                let passkey = match verified { Ok(passkey) => passkey, Err(e) => {
                    audit("register.rejected", Some(&invite.user_id), &e.chars().take(200).collect::<String>());
                    return json_reply(400, json!({ "error": "This device could not be verified." }), None);
                } };
                let stored = serde_json::to_value(&passkey)?;
                let flag = |name: &str| stored["cred"][name].as_bool().ok_or("missing credential flag");
                if !flag("user_verified")? || flag("backup_eligible")? || flag("backup_state")? {
                    audit("register.rejected", Some(&invite.user_id), "synced or unverified credentials are not allowed");
                    return json_reply(403, json!({ "error": "This device is not allowed. Use a device-bound passkey or security key, not a synced passkey." }), None);
                }
                if db.execute("UPDATE invites SET used_at = ? WHERE id = ? AND used_at IS NULL", params![now(), invite.id])? != 1 { return invalid(); }
                let id = B64URL.encode(passkey.cred_id());
                db.execute("INSERT INTO credentials (id, user_id, public_key, counter, aaguid, fmt, created) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    params![id, invite.user_id, stored.to_string().into_bytes(), stored["cred"]["counter"].as_u64().unwrap_or(0), "", stored["cred"]["attestation_format"].as_str().unwrap_or("none"), now()])?;
                audit("register.ok", Some(&invite.user_id), &id);
                json_reply(200, json!({ "ok": true }), None)
            }
            "/auth/login/options" => {
                let (challenge, state) = self.wa.start_discoverable_authentication()?;
                json_reply(200, json!({ "challengeId": new_challenge(&db, serde_json::to_string(&state)?, "login", None)?, "options": challenge.public_key }), None)
            }
            "/auth/login/verify" => {
                let input = input()?;
                let refuse = |detail: &str, user: Option<&str>| { audit("login.rejected", user, detail); json_reply(401, json!({ "error": "Login failed." }), None) };
                let Some((state, _)) = take_challenge(&db, &input["challengeId"], "login") else { return refuse("challenge", None) };
                let credential: Option<CredentialRow> = input["response"]["id"].as_str().and_then(|id| db.query_row(
                    "SELECT c.id, c.user_id, c.public_key, c.revoked_at, u.disabled_at FROM credentials c JOIN users u ON u.id = c.user_id WHERE c.id = ?",
                    [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).ok());
                let Some((id, user, stored, revoked, disabled)) = credential else { return refuse("unknown credential", None) };
                if revoked.is_some() || disabled.is_some() { return refuse("revoked", Some(&user)); }
                let verified = (|| -> Res<(Passkey, AuthenticationResult)> {
                    let passkey: Passkey = serde_json::from_slice(&stored)?;
                    let response: PublicKeyCredential = serde_json::from_value(input["response"].clone())?;
                    if self.wa.identify_discoverable_authentication(&response)?.0.to_string() != user { return Err("user handle does not match".into()); }
                    let result = self.wa.finish_discoverable_authentication_v2(&response, serde_json::from_str::<DiscoverableAuthentication>(&state)?, &passkey)?;
                    Ok((passkey, result))
                })();
                let (mut passkey, result) = match verified { Ok(v) => v, Err(e) => return refuse(&e.to_string().chars().take(200).collect::<String>(), Some(&user)) };
                if result.backup_eligible() || result.backup_state() { return refuse("credential became synced", Some(&user)); }
                passkey.update_credential(&result);
                db.execute("UPDATE credentials SET public_key = ?, counter = ?, last_used = ? WHERE id = ?", params![serde_json::to_vec(&passkey)?, result.counter(), now(), id])?;
                db.execute("DELETE FROM sessions WHERE last_seen < ? OR created < ?", params![now() - IDLE_MS, now() - SESSION_MS])?;
                let value = token();
                db.execute("INSERT INTO sessions (hash, user_id, created, last_seen) VALUES (?, ?, ?, ?)", params![sha256(&value), user, now(), now()])?;
                audit("login.ok", Some(&user), &id);
                let services: Vec<String> = db.prepare("SELECT service FROM access WHERE user_id = ? ORDER BY service")?.query_map([&user], |r| r.get(0))?.collect::<Result<_, _>>()?;
                let services: Vec<&String> = services.iter().filter(|s| self.services.contains_key(s.as_str())).collect();
                json_reply(200, json!({ "ok": true, "services": services }), Some(session_cookie(&value, SESSION_MS / 1000)))
            }
            _ => Err("route".into()),
        }
    }
}

fn admin(db: &Connection, origin: &str, known: &[String], args: &[&str]) -> Res<()> {
    let check = |service: &str| if known.iter().any(|k| k == service) { Ok(()) } else { Err(format!("Unknown service: {service} (configured: {})", known.join(", "))) };
    let user = |name: &str| db.query_row("SELECT id FROM users WHERE name = ?", [name], |r| r.get::<_, String>(0)).map_err(|_| format!("Unknown user: {name}"));
    let end_sessions = |id: &str| db.execute("DELETE FROM sessions WHERE user_id = ?", [id]);
    match args {
        ["invite", name, services, ..] => {
            services.split(',').try_for_each(check)?;
            let id = user(name).or_else(|_| -> Res<String> {
                let id = Uuid::new_v4().to_string();
                db.execute("INSERT INTO users (id, name, created) VALUES (?, ?, ?)", params![id, name, now()])?;
                Ok(id)
            })?;
            for service in services.split(',') { db.execute("INSERT OR IGNORE INTO access (user_id, service) VALUES (?, ?)", [&id, service])?; }
            let (token, code) = (token(), (0..10).map(|_| CODE_ALPHABET[rand::random_range(0..CODE_ALPHABET.len())] as char).collect::<String>());
            db.execute("INSERT INTO invites (id, token_hash, code_hash, user_id, expires) VALUES (?, ?, ?, ?, ?)", params![Uuid::new_v4().to_string(), sha256(&token), sha256(&code), id, now() + INVITE_MS])?;
            log(db, "invite.created", Some(&id), Some(services), None);
            println!("Send through one channel: {origin}/register#{token}\nSend through another:     {code}\nExpires in 15 minutes.");
        }
        ["list", ..] => println!("{}", serde_json::to_string_pretty(&json!({
            "users": rows(db, "SELECT u.name, u.disabled_at, (SELECT group_concat(service) FROM access a WHERE a.user_id = u.id) AS services FROM users u")?,
            "credentials": rows(db, "SELECT c.id, u.name, c.fmt, c.aaguid, c.created, c.last_used, c.revoked_at FROM credentials c JOIN users u ON u.id = c.user_id")?,
        }))?),
        ["audit", ..] => println!("{}", serde_json::to_string_pretty(&rows(db, "SELECT * FROM audit ORDER BY at DESC LIMIT 50")?)?),
        ["grant", name, service, ..] => {
            check(service)?;
            let id = user(name)?;
            db.execute("INSERT OR IGNORE INTO access (user_id, service) VALUES (?, ?)", [&id, *service])?;
            log(db, "access.granted", Some(&id), Some(service), None);
        }
        ["revoke", name, service, ..] => {
            let id = user(name)?;
            db.execute("DELETE FROM access WHERE user_id = ? AND service = ?", [&id, *service])?;
            log(db, "access.revoked", Some(&id), Some(service), None);
        }
        ["revoke-credential", credential, ..] => {
            let id: String = db.query_row("SELECT user_id FROM credentials WHERE id = ?", [credential], |r| r.get(0)).map_err(|_| format!("Unknown credential: {credential}"))?;
            db.execute("UPDATE credentials SET revoked_at = ? WHERE id = ?", params![now(), credential])?;
            end_sessions(&id)?;
            log(db, "credential.revoked", Some(&id), Some(credential), None);
        }
        ["disable", name, ..] => {
            let id = user(name)?;
            db.execute("UPDATE users SET disabled_at = ? WHERE id = ?", params![now(), id])?;
            db.execute("UPDATE invites SET used_at = ? WHERE user_id = ? AND used_at IS NULL", params![now(), id])?;
            end_sessions(&id)?;
            log(db, "user.disabled", Some(&id), None, None);
        }
        _ => {
            eprintln!("Usage: nullegress admin invite <user> <service,service> | list | audit | grant <user> <service> | revoke <user> <service> | revoke-credential <id> | disable <user>");
            std::process::exit(2);
        }
    }
    Ok(())
}

async fn listen(port: u16, router: Router) -> Res<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    Ok(tokio::spawn(async move { axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() }))
}

#[tokio::main]
async fn main() -> Res<()> {
    unsafe { libc::umask(0o077) };
    let env = |name: &str, default: &str| std::env::var(name).unwrap_or(default.into());
    let origin = env("PUBLIC_ORIGIN", "http://localhost:8000");
    let db = open_db(&env("AUTH_DB", ".data/auth.db"))?;
    let config: serde_json::Map<String, Value> = serde_json::from_str(&env("SERVICES", r#"{"crm":{"target":"http://127.0.0.1:8080","sandboxPort":8001}}"#))?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "admin") { return admin(&db, &origin, &config.keys().cloned().collect::<Vec<_>>(), &args[1..].iter().map(String::as_str).collect::<Vec<_>>()); }

    let public = Url::parse(&origin)?;
    if public.scheme() != "https" && public.host_str() != Some("localhost") { return Err("WebAuthn needs an https origin".into()); }
    let mut services = HashMap::new();
    let mut ports = vec![];
    for (name, service) in config {
        let port = service["sandboxPort"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or(format!("{name}: sandboxPort"))?;
        let sandbox = service["sandboxOrigin"].as_str().map_or(format!("http://127.0.0.1:{port}"), String::from);
        check_sandbox_origin(&name, &sandbox, &public)?;
        let target = Url::parse(service["target"].as_str().ok_or(format!("{name}: target"))?)?;
        if target.scheme() != "http" || !matches!(target.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) || target.path() != "/" { return Err(format!("{name}: target must be http://<ip>:<port>").into()); }
        let host = host_of(&target);
        let sso_key = match service["ssoSecretFile"].as_str() {
            Some(path) => {
                let key = std::fs::read_to_string(path).map_err(|e| format!("{name}: ssoSecretFile: {e}"))?.trim().as_bytes().to_vec();
                if key.len() < 32 { return Err(format!("{name}: ssoSecretFile must hold at least 32 bytes").into()); }
                Some(key)
            }
            None => None,
        };
        services.insert(name.clone(), Service { origin: sandbox, base: Url::parse(&format!("http://{host}"))?, host, sso_key });
        ports.push((name, port));
    }
    let app = Arc::new(App {
        db: Mutex::new(db),
        wa: WebauthnBuilder::new(public.host_str().ok_or("origin host")?, &public)?.rp_name("NullEgress").build()?,
        services,
        tickets: Default::default(),
        rate: Default::default(),
        rate_limit: env("GW_RATE_LIMIT", "30").parse()?,
        min_chromium: env("GW_MIN_CHROMIUM", "157").parse()?,
        client: Client::builder(TokioExecutor::new()).build_http(),
        boot: format!("<script>{}</script>", Regex::new(r"(?i)</script")?.replace_all(SHIM, r"<\/script")),
    });

    let trusted = app.clone();
    let mut servers = vec![listen(env("TRUSTED_PORT", "8000").parse()?, Router::new().fallback(move |ConnectInfo(addr): ConnectInfo<SocketAddr>, req: Request| {
        let app = trusted.clone();
        async move {
            let mut response = app.trusted(&client_ip(addr, req.headers()), req).await;
            response.headers_mut().insert("x-content-type-options", HeaderValue::from_static("nosniff"));
            response.headers_mut().insert("referrer-policy", HeaderValue::from_static("no-referrer"));
            response
        }
    })).await?];
    for (name, port) in ports {
        let app = app.clone();
        servers.push(listen(port, Router::new().fallback(move |req: Request| {
            let (app, name) = (app.clone(), name.clone());
            async move { app.sandbox(&name, req).await }
        })).await?);
    }
    println!("Gateway: {origin}");
    for server in servers { server.await?; }
    Ok(())
}

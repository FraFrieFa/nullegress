import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  SettingsService,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';

// The software authenticator (6028b017-b1d4-4c02-b4b3-afcdafc96bb2) must stay out of this list.
const WINDOWS_HELLO_HARDWARE = new Set([
  '08987058-cadc-4b81-b6e1-30de50dcbe96', // Windows Hello Hardware Authenticator
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9', // Windows Hello VBS Hardware Authenticator
]);
const INVITE_MS = 15 * 60 * 1000;
const CHALLENGE_MS = 60 * 1000;
const IDLE_MS = 15 * 60 * 1000;
const SESSION_MS = 12 * 60 * 60 * 1000;
const MAX_CODE_ATTEMPTS = 5;
const MAX_JSON = 64 * 1024;
const RATE_WINDOW_MS = 60 * 1000;
const COOKIE = '__Host-gw_session';
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const equalHashes = (a, b) => crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
const randomToken = () => crypto.randomBytes(32).toString('base64url');
const randomCode = () => Array.from({ length: 10 }, () => CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]).join('');
const page = name => fs.readFileSync(new URL(`./${name}`, import.meta.url), 'utf8');

export const openDatabase = dbPath => {
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, disabled_at INTEGER);
    CREATE TABLE IF NOT EXISTS access (user_id TEXT NOT NULL REFERENCES users(id), service TEXT NOT NULL, PRIMARY KEY (user_id, service));
    CREATE TABLE IF NOT EXISTS invites (id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, code_hash TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id), expires INTEGER NOT NULL, used_at INTEGER, attempts INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), public_key BLOB NOT NULL, counter INTEGER NOT NULL, aaguid TEXT NOT NULL, fmt TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER, revoked_at INTEGER);
    CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, challenge TEXT NOT NULL, kind TEXT NOT NULL, invite_id TEXT, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS audit (at INTEGER NOT NULL, event TEXT NOT NULL, user_id TEXT, detail TEXT, ip TEXT);
    -- Backend cookie jars, one per (session, service). FK to sessions with
    -- ON DELETE CASCADE so a jar cannot outlive its session: logout, idle
    -- timeout and revocation all drop the backend cookies automatically, which
    -- also bounds this table's growth. session_hash IS the gateway's sessionId.
    CREATE TABLE IF NOT EXISTS cookie_jars (session_hash TEXT NOT NULL REFERENCES sessions(hash) ON DELETE CASCADE, service TEXT NOT NULL, cookies TEXT NOT NULL, PRIMARY KEY (session_hash, service));
  `);
  if (dbPath !== ':memory:') fs.chmodSync(dbPath, 0o600);
  return db;
};

// Durable backing store for the gateway's per-(session, service) cookie jars, so
// backend logins survive a gateway process restart. Jars hold an untrusted
// machine's own session cookies (never gateway credentials); they live in the
// same SQLite file as sessions and are cascade-deleted with their session. The
// gateway stays storage-agnostic: it only needs { load, save }. Returns null
// entries for a sessionId with no persisted jar (e.g. the in-memory test auth,
// whose sessionId has no sessions row), and swallows FK failures so a jar for a
// non-persisted session degrades to memory rather than throwing.
export const createJarStore = db => ({
  load: (sessionHash, service) => {
    const row = db.prepare('SELECT cookies FROM cookie_jars WHERE session_hash = ? AND service = ?').get(sessionHash, service);
    if (!row) return null;
    try { return Object.entries(JSON.parse(row.cookies)); } catch { return null; }
  },
  save: (sessionHash, service, entries) => {
    try {
      if (!entries.length) {
        db.prepare('DELETE FROM cookie_jars WHERE session_hash = ? AND service = ?').run(sessionHash, service);
        return;
      }
      db.prepare('INSERT INTO cookie_jars (session_hash, service, cookies) VALUES (?, ?, ?) ON CONFLICT(session_hash, service) DO UPDATE SET cookies = excluded.cookies')
        .run(sessionHash, service, JSON.stringify(Object.fromEntries(entries)));
    } catch {
      // No sessions row for this hash (FK) — nothing to persist; the gateway
      // keeps using its in-memory jar for the session's lifetime.
    }
  },
});

export const createAdmin = (db, publicOrigin) => {
  const log = (event, userId, detail) => db.prepare('INSERT INTO audit (at, event, user_id, detail) VALUES (?, ?, ?, ?)').run(Date.now(), event, userId ?? null, detail ?? null);
  const userByName = name => db.prepare('SELECT * FROM users WHERE name = ?').get(name);
  const requireUser = name => {
    const user = userByName(name);
    if (!user) throw new Error(`Unknown user: ${name}`);
    return user;
  };
  const endSessions = userId => db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  return {
    invite(name, services) {
      let user = userByName(name);
      if (!user) {
        user = { id: crypto.randomUUID(), name };
        db.prepare('INSERT INTO users (id, name, created) VALUES (?, ?, ?)').run(user.id, name, Date.now());
      }
      for (const service of services) db.prepare('INSERT OR IGNORE INTO access (user_id, service) VALUES (?, ?)').run(user.id, service);
      const token = randomToken();
      const code = randomCode();
      db.prepare('INSERT INTO invites (id, token_hash, code_hash, user_id, expires) VALUES (?, ?, ?, ?, ?)')
        .run(crypto.randomUUID(), sha256(token), sha256(code), user.id, Date.now() + INVITE_MS);
      log('invite.created', user.id, services.join(','));
      return { link: `${publicOrigin}/register#${token}`, token, code };
    },
    revokeCredential(id) {
      const credential = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id);
      if (!credential) throw new Error(`Unknown credential: ${id}`);
      db.prepare('UPDATE credentials SET revoked_at = ? WHERE id = ?').run(Date.now(), id);
      endSessions(credential.user_id);
      log('credential.revoked', credential.user_id, id);
    },
    disableUser(name) {
      const user = requireUser(name);
      db.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), user.id);
      db.prepare('UPDATE invites SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(Date.now(), user.id);
      endSessions(user.id);
      log('user.disabled', user.id);
    },
    grant(name, service) {
      const user = requireUser(name);
      db.prepare('INSERT OR IGNORE INTO access (user_id, service) VALUES (?, ?)').run(user.id, service);
      log('access.granted', user.id, service);
    },
    revoke(name, service) {
      const user = requireUser(name);
      db.prepare('DELETE FROM access WHERE user_id = ? AND service = ?').run(user.id, service);
      log('access.revoked', user.id, service);
    },
    list() {
      return {
        users: db.prepare("SELECT u.name, u.disabled_at, (SELECT group_concat(service) FROM access a WHERE a.user_id = u.id) AS services FROM users u").all(),
        credentials: db.prepare('SELECT c.id, u.name, c.fmt, c.aaguid, c.created, c.last_used, c.revoked_at FROM credentials c JOIN users u ON u.id = c.user_id').all(),
      };
    },
    audit(limit = 50) {
      return db.prepare('SELECT * FROM audit ORDER BY at DESC LIMIT ?').all(limit);
    },
  };
};

export const createAuth = ({ db, origin, rpName = 'Secure Gateway', unsafeAcceptVirtualAuthenticator = false, rateLimit = 30 }) => {
  const parsedOrigin = new URL(origin);
  if (parsedOrigin.protocol !== 'https:' && parsedOrigin.hostname !== 'localhost') throw new Error('WebAuthn needs an https origin');
  const rpID = parsedOrigin.hostname;

  if (!unsafeAcceptVirtualAuthenticator) {
    SettingsService.setRootCertificates({
      identifier: 'tpm',
      certificates: [fs.readFileSync(new URL('./roots/microsoft-tpm-root-2014.crt', import.meta.url))],
    });
    if (SettingsService.getRootCertificates({ identifier: 'tpm' }).length === 0) throw new Error('TPM root certificates are missing');
  }

  const log = (event, userId, detail, req) => db.prepare('INSERT INTO audit (at, event, user_id, detail, ip) VALUES (?, ?, ?, ?, ?)')
    .run(Date.now(), event, userId ?? null, detail ?? null, req?.socket.remoteAddress ?? null);

  const rate = new Map();
  const limited = req => {
    const ip = req.socket.remoteAddress;
    const now = Date.now();
    const entry = rate.get(ip);
    if (!entry || now - entry.start > RATE_WINDOW_MS) {
      rate.set(ip, { start: now, count: 1 });
      return false;
    }
    entry.count++;
    return entry.count > rateLimit;
  };

  const newChallenge = (challenge, kind, inviteId = null) => {
    db.prepare('DELETE FROM challenges WHERE expires < ?').run(Date.now());
    const id = randomToken();
    db.prepare('INSERT INTO challenges (id, challenge, kind, invite_id, expires) VALUES (?, ?, ?, ?, ?)').run(id, challenge, kind, inviteId, Date.now() + CHALLENGE_MS);
    return id;
  };
  const takeChallenge = (id, kind) => {
    if (typeof id !== 'string') return null;
    const row = db.prepare('SELECT * FROM challenges WHERE id = ? AND kind = ? AND expires >= ?').get(id, kind, Date.now());
    db.prepare('DELETE FROM challenges WHERE id = ?').run(id);
    return row ?? null;
  };

  const activeInvite = token => {
    if (typeof token !== 'string' || token.length > 256) return null;
    const row = db.prepare('SELECT i.*, u.name, u.disabled_at FROM invites i JOIN users u ON u.id = i.user_id WHERE i.token_hash = ?').get(sha256(token));
    if (!row || row.used_at || row.disabled_at || row.expires < Date.now() || row.attempts >= MAX_CODE_ATTEMPTS) return null;
    return row;
  };

  const attestationProblem = info => {
    if (!info.userVerified) return 'user verification is required';
    if (info.credentialDeviceType !== 'singleDevice' || info.credentialBackedUp) return 'synced credentials are not allowed';
    if (unsafeAcceptVirtualAuthenticator) return null;
    if (info.fmt !== 'tpm') return `attestation must be TPM, got ${info.fmt}`;
    if (!WINDOWS_HELLO_HARDWARE.has(info.aaguid)) return `authenticator not allowed: ${info.aaguid}`;
    return null;
  };

  const readJson = req => new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_JSON) {
        reject(new Error('too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (error) { reject(error); }
    });
    req.on('error', reject);
  });

  const json = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
    res.end(JSON.stringify(body));
  };

  const sessionCookie = (value, maxAge) => `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
  const readCookie = req => req.headers.cookie?.match(new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]{43})(?:;|$)`))?.[1];

  const check = req => {
    const value = readCookie(req);
    if (!value) return null;
    const hash = sha256(value);
    const row = db.prepare('SELECT s.*, u.name, u.disabled_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash = ?').get(hash);
    if (!row) return null;
    const now = Date.now();
    if (row.disabled_at || now - row.last_seen > IDLE_MS || now - row.created > SESSION_MS) {
      db.prepare('DELETE FROM sessions WHERE hash = ?').run(hash);
      log('session.expired', row.user_id, null, req);
      return null;
    }
    db.prepare('UPDATE sessions SET last_seen = ? WHERE hash = ?').run(now, hash);
    return { userId: row.user_id, userName: row.name, sessionId: hash };
  };

  const allows = (userId, service) => Boolean(db.prepare('SELECT 1 FROM access WHERE user_id = ? AND service = ?').get(userId, service));

  const routes = {
    'POST /auth/invite': async (req, res) => {
      const { token } = await readJson(req);
      const invite = activeInvite(token);
      if (!invite) return json(res, 404, { error: 'This invite is not valid.' });
      const services = db.prepare('SELECT service FROM access WHERE user_id = ?').all(invite.user_id).map(row => row.service);
      json(res, 200, { name: invite.name, services });
    },
    'POST /auth/register/options': async (req, res) => {
      const { token } = await readJson(req);
      const invite = activeInvite(token);
      if (!invite) return json(res, 404, { error: 'This invite is not valid.' });
      const existing = db.prepare('SELECT id FROM credentials WHERE user_id = ? AND revoked_at IS NULL').all(invite.user_id);
      const options = await generateRegistrationOptions({
        rpName,
        rpID,
        userName: invite.name,
        userID: Buffer.from(invite.user_id),
        attestationType: 'direct',
        excludeCredentials: existing.map(row => ({ id: row.id })),
        supportedAlgorithmIDs: [-7, -257],
        authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
      });
      json(res, 200, { challengeId: newChallenge(options.challenge, 'register', invite.id), options });
    },
    'POST /auth/register/verify': async (req, res) => {
      const { token, code, challengeId, response } = await readJson(req);
      const invite = activeInvite(token);
      if (!invite) return json(res, 404, { error: 'This invite is not valid.' });
      db.prepare('UPDATE invites SET attempts = attempts + 1 WHERE id = ?').run(invite.id);
      if (typeof code !== 'string' || !equalHashes(sha256(code.trim().toUpperCase()), invite.code_hash)) {
        log('invite.bad_code', invite.user_id, null, req);
        return json(res, 403, { error: 'The confirmation code is wrong.' });
      }
      const challenge = takeChallenge(challengeId, 'register');
      if (!challenge || challenge.invite_id !== invite.id) return json(res, 400, { error: 'This request expired. Try again.' });
      let info;
      try {
        const verification = await verifyRegistrationResponse({
          response,
          expectedChallenge: challenge.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          requireUserVerification: true,
        });
        if (!verification.verified) throw new Error('not verified');
        info = verification.registrationInfo;
      } catch (error) {
        log('register.rejected', invite.user_id, String(error.message).slice(0, 200), req);
        return json(res, 400, { error: 'This device could not be verified.' });
      }
      const problem = attestationProblem(info);
      if (problem) {
        log('register.rejected', invite.user_id, problem, req);
        return json(res, 403, { error: 'This device is not allowed. A Windows Hello TPM is required.' });
      }
      const claimed = db.prepare('UPDATE invites SET used_at = ? WHERE id = ? AND used_at IS NULL').run(Date.now(), invite.id);
      if (claimed.changes !== 1) return json(res, 404, { error: 'This invite is not valid.' });
      db.prepare('INSERT INTO credentials (id, user_id, public_key, counter, aaguid, fmt, created) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(info.credential.id, invite.user_id, Buffer.from(info.credential.publicKey), info.credential.counter, info.aaguid, info.fmt, Date.now());
      log('register.ok', invite.user_id, info.credential.id, req);
      json(res, 200, { ok: true });
    },
    'POST /auth/login/options': async (req, res) => {
      const options = await generateAuthenticationOptions({ rpID, userVerification: 'required', allowCredentials: [] });
      json(res, 200, { challengeId: newChallenge(options.challenge, 'login'), options });
    },
    'POST /auth/login/verify': async (req, res) => {
      const { challengeId, response } = await readJson(req);
      const refuse = (detail, userId) => {
        log('login.rejected', userId, detail, req);
        json(res, 401, { error: 'Login failed.' });
      };
      const challenge = takeChallenge(challengeId, 'login');
      if (!challenge) return refuse('challenge');
      const credential = typeof response?.id === 'string'
        ? db.prepare('SELECT c.*, u.disabled_at FROM credentials c JOIN users u ON u.id = c.user_id WHERE c.id = ?').get(response.id)
        : null;
      if (!credential) return refuse('unknown credential');
      if (credential.revoked_at || credential.disabled_at) return refuse('revoked', credential.user_id);
      let info;
      try {
        const verification = await verifyAuthenticationResponse({
          response,
          expectedChallenge: challenge.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          requireUserVerification: true,
          credential: { id: credential.id, publicKey: new Uint8Array(credential.public_key), counter: credential.counter },
        });
        if (!verification.verified) throw new Error('not verified');
        info = verification.authenticationInfo;
      } catch (error) {
        return refuse(String(error.message).slice(0, 200), credential.user_id);
      }
      if (info.credentialBackedUp) return refuse('credential became synced', credential.user_id);
      db.prepare('UPDATE credentials SET counter = ?, last_used = ? WHERE id = ?').run(info.newCounter, Date.now(), credential.id);
      const value = randomToken();
      const now = Date.now();
      db.prepare('INSERT INTO sessions (hash, user_id, created, last_seen) VALUES (?, ?, ?, ?)').run(sha256(value), credential.user_id, now, now);
      log('login.ok', credential.user_id, credential.id, req);
      json(res, 200, { ok: true }, { 'set-cookie': sessionCookie(value, SESSION_MS / 1000) });
    },
    'POST /auth/logout': async (req, res) => {
      const session = check(req);
      if (session) {
        db.prepare('DELETE FROM sessions WHERE hash = ?').run(session.sessionId);
        log('logout', session.userId, null, req);
      }
      json(res, 200, { ok: true }, { 'set-cookie': sessionCookie('', 0) });
    },
  };

  const servePage = (res, file) => {
    const nonce = crypto.randomBytes(16).toString('base64');
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    });
    res.end(page(file).replaceAll('{{NONCE}}', nonce));
  };

  const handle = async (req, res, url) => {
    if (req.method === 'GET' && url.pathname === '/login') { servePage(res, 'login.html'); return true; }
    if (req.method === 'GET' && url.pathname === '/register') { servePage(res, 'register.html'); return true; }
    const route = routes[`${req.method} ${url.pathname}`];
    if (!route) return false;
    if (req.headers['sec-fetch-site'] !== 'same-origin' || !String(req.headers['content-type']).startsWith('application/json')) {
      json(res, 403, { error: 'Forbidden' });
      return true;
    }
    if (limited(req)) {
      log('rate_limited', null, url.pathname, req);
      json(res, 429, { error: 'Too many attempts. Wait a minute.' });
      return true;
    }
    try {
      await route(req, res);
    } catch {
      if (!res.headersSent) json(res, 400, { error: 'Invalid request.' });
    }
    return true;
  };

  return { handle, check, allows };
};

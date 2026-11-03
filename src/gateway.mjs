import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';

// Block-all CSP: the frame has no ambient network. `connect-src 'none'` (also
// implied by `default-src 'none'`, but stated for auditors) refuses native
// fetch/XHR/WebSocket/EventSource; `form-action 'none'` refuses native form
// navigation. The only egress is postMessage to the trusted parent, which CSP
// does not gate — that is the intended single channel (window.NE in the shim).
const FRAME_CSP = "default-src 'none'; connect-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; media-src data: blob:; form-action 'none'; base-uri 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; manifest-src 'none'";
const MAX_BODY = 20 * 1024 * 1024;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const BLOCKED_REQUEST_HEADERS = new Set(['host', 'cookie', 'connection', 'content-length', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'proxy-authorization', 'proxy-connection', 'keep-alive', 'expect', 'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'x-gateway-user']);
const BLOCKED_RESPONSE_HEADERS = new Set(['set-cookie', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'upgrade', 'trailer', 'te']);
const shim = fs.readFileSync(new URL('./frame-shim.js', import.meta.url), 'utf8');
const shell = fs.readFileSync(new URL('./shell.html', import.meta.url), 'utf8');
const TICKET_MS = 30 * 1000;
const TICKET_PARAM = '__gw_ticket';
const escapeHtml = value => String(value).replace(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`);

// Isolation depends on a Chromium fix for the connection-allowlist leak (a
// `<link rel=preconnect>` added by script during navigation escapes the empty
// allowlist). Found in 156, fixed in 157 (see PRECONNECT-LEAK.md). The browser is
// a cooperating party here — the adversary is the sandboxed content, not the user —
// so its self-reported version is a sound basis for refusing to serve the app to a
// browser that lacks the fix. Major-version granularity is enough (156 bad, 157 good),
// so the default-sent `Sec-CH-UA` low-entropy hint suffices; no Accept-CH round trip.
const MIN_CHROMIUM_MAJOR = Number(process.env.GW_MIN_CHROMIUM ?? 157);
// Highest version among real Chromium brands in Sec-CH-UA, or null if none/absent
// (non-Chromium browsers send no Sec-CH-UA and are treated as unpatched).
const chromiumMajor = secChUa => {
  if (typeof secChUa !== 'string') return null;
  let max = null;
  for (const [, brand, version] of secChUa.matchAll(/"([^"]*)";\s*v="(\d+)"/g)) {
    if (/chromium|chrome|edge/i.test(brand)) max = Math.max(max ?? 0, Number(version));
  }
  return max;
};

export const openAccessForTests = {
  handle: async () => false,
  check: () => ({ userId: 'test', userName: 'test', sessionId: 'test' }),
  allows: () => true,
};

export const validPath = path => typeof path === 'string'
  && path.length <= 8192
  && path.startsWith('/')
  && !path.startsWith('//')
  && !/[\\\u0000- \u007f-￿]/.test(path);

const readBody = (req, limit) => new Promise((resolve, reject) => {
  const chunks = [];
  let size = 0;
  req.on('data', chunk => {
    size += chunk.length;
    if (size > limit) {
      reject(new Error('too large'));
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => resolve(Buffer.concat(chunks)));
  req.on('error', reject);
});

const createService = ({ target, useShim = true }) => {
  const targetUrl = new URL(target);

  const toMachine = (method, path, headers, body, jar) => new Promise((resolve, reject) => {
    const outgoing = { ...headers, host: targetUrl.host, 'content-length': String(body.length) };
    if (jar?.size) outgoing.cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ');
    const request = http.request({ host: targetUrl.hostname, port: targetUrl.port, method, path, headers: outgoing }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        for (const cookie of response.headers['set-cookie'] ?? []) {
          const [pair] = cookie.split(';');
          const split = pair.indexOf('=');
          if (jar && split > 0) jar.set(pair.slice(0, split).trim(), pair.slice(split + 1).trim());
        }
        if (process.env.GW_LOG) console.error(method, path, response.statusCode, response.headers['content-type']);
        resolve({ status: response.statusCode, statusText: response.statusMessage, headers: response.headers, body: Buffer.concat(chunks) });
      });
      response.on('error', reject);
    });
    request.setTimeout(60000, () => request.destroy(new Error('machine timeout')));
    request.on('error', reject);
    request.end(body);
  });

  const asset = async (path, cache) => {
    if (!cache.has(path)) cache.set(path, toMachine('GET', path, {}, Buffer.alloc(0)));
    const response = await cache.get(path);
    return response.status === 200 ? response : null;
  };

  const resolveAsset = (reference, base) => {
    if (/^(data:|blob:|#)/i.test(reference)) return null;
    const url = new URL(reference, `http://machine${base}`);
    return url.origin === 'http://machine' ? url.pathname + url.search : null;
  };

  const inlineCss = async (css, base, cache) => {
    const references = [...new Set([...css.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)].map(match => match[1]))];
    const replacements = new Map();
    await Promise.all(references.map(async reference => {
      const path = resolveAsset(reference, base);
      if (!path) return;
      const file = await asset(path.split(/[?#]/)[0], cache);
      if (!file) return;
      const type = String(file.headers['content-type'] ?? 'application/octet-stream').split(';')[0];
      replacements.set(reference, `data:${type};base64,${file.body.toString('base64')}`);
    }));
    return css.replace(/url\(\s*["']?([^"')]+)["']?\s*\)/g, (whole, reference) =>
      replacements.has(reference) ? `url("${replacements.get(reference)}")` : resolveAsset(reference, base) ? 'url("data:,")' : whole);
  };

  const replaceAsync = async (text, pattern, replacer) => {
    const matches = [...text.matchAll(pattern)];
    const replaced = await Promise.all(matches.map(replacer));
    let index = 0;
    return text.replace(pattern, () => replaced[index++]);
  };

  const packPage = async (html, base) => {
    const cache = new Map();
    let page = html.replace(/<link\b[^>]*\brel=["']?(preload|icon|alternate icon|preconnect|prefetch|dns-prefetch|modulepreload)\b[^>]*>/gi, whole => {
      const href = whole.match(/\bhref=["']([^"']+)["']/i)?.[1];
      return href && resolveAsset(href, base) ? '' : whole;
    });
    page = await replaceAsync(page, /<script\b([^>]*?)\bsrc=["']([^"']+)["']([^>]*)><\/script>/gi, async match => {
      const path = resolveAsset(match[2], base);
      if (!path) return match[0];
      const file = await asset(path, cache);
      if (!file) return '';
      return `<script${match[1]}${match[3]}>${file.body.toString('utf8').replace(/<\/script/gi, '<\\/script')}</script>`;
    });
    page = await replaceAsync(page, /<link\b[^>]*\brel=["']?stylesheet["']?[^>]*>/gi, async match => {
      const href = match[0].match(/\bhref=["']([^"']+)["']/i)?.[1];
      const path = href && resolveAsset(href, base);
      if (!path) return match[0];
      const file = await asset(path, cache);
      if (!file) return '';
      const id = match[0].match(/\bid=["']([^"']+)["']/i)?.[1];
      const css = await inlineCss(file.body.toString('utf8'), path.split('?')[0], cache);
      return `<style${id ? ` id="${id}"` : ''}>${css.replace(/<\/style/gi, '<\\/style')}</style>`;
    });
    const boot = useShim ? `<script>${shim.replace(/<\/script/gi, '<\\/script')}</script>` : '';
    return /<head\b[^>]*>/i.test(page)
      ? page.replace(/<head\b[^>]*>/i, whole => `${whole}${boot}`)
      : `${boot}${page}`;
  };

  return { toMachine, packPage, host: targetUrl.host };
};

export const createGateway = ({ services, trustedPort, auth, jarStore }) => {
  if (!auth) throw new Error('The gateway needs an auth system');
  const runtime = new Map(Object.entries(services).map(([name, config]) => [name, {
    ...config,
    ...createService(config),
    sandboxOrigin: config.sandboxOrigin ?? `http://127.0.0.1:${config.sandboxPort}`,
  }]));
  const jars = new Map();
  const tickets = new Map();

  // Per-(session, service) backend cookie jar. With a jarStore the jar is
  // hydrated from durable storage on first use (so backend logins survive a
  // gateway restart) and re-persisted after each backend exchange; without one
  // it is pure in-memory (previous behaviour). A refresh of the browser page
  // already kept the login via the same gw_session; this closes the restart gap.
  const jarFor = (sessionId, service) => {
    const key = `${sessionId}/${service}`;
    if (!jars.has(key)) {
      const loaded = jarStore?.load(sessionId, service);
      jars.set(key, new Map(loaded ?? []));
    }
    return jars.get(key);
  };
  const persistJar = (sessionId, service) => {
    if (!jarStore) return;
    jarStore.save(sessionId, service, [...jarFor(sessionId, service)]);
  };
  const issueTicket = (service, user, sessionId) => {
    const now = Date.now();
    for (const [key, ticket] of tickets) if (ticket.expires < now) tickets.delete(key);
    const value = crypto.randomBytes(32).toString('base64url');
    tickets.set(value, { service, user, sessionId, expires: now + TICKET_MS });
    return value;
  };
  const redeemTicket = (value, service) => {
    const ticket = value && tickets.get(value);
    if (!ticket) return null;
    tickets.delete(value);
    return ticket.service === service && ticket.expires >= Date.now() ? ticket : null;
  };

  const trusted = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');
    if (await auth.handle(req, res, url)) return;
    const match = url.pathname.match(/^\/s\/([a-z0-9-]+)\/(gw)?$/);
    const name = match?.[1];
    const service = name && runtime.get(name);
    if (!service) return res.writeHead(404).end();
    const user = auth.check(req);

    if (req.method === 'GET' && !match[2]) {
      if (!user) return res.writeHead(302, { location: `/login?next=${encodeURIComponent(url.pathname)}` }).end();
      if (!auth.allows(user.userId, name)) return res.writeHead(403, { 'content-type': 'text/plain' }).end('You do not have access to this service.');
      const app = url.searchParams.get('app') ?? '/';
      if (!validPath(app)) return res.writeHead(400).end();
      const nonce = crypto.randomBytes(16).toString('base64');
      // Fail closed: never issue a ticket or serve the app frame to a browser that
      // lacks the connection-allowlist fix (Chromium >= MIN_CHROMIUM_MAJOR). The
      // sandboxed content is the adversary, so we cannot rely on an unpatched engine
      // to hold the isolation boundary. A missing/non-Chromium Sec-CH-UA is blocked too.
      const major = chromiumMajor(req.headers['sec-ch-ua']);
      if (major === null || major < MIN_CHROMIUM_MAJOR) {
        res.writeHead(403, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'content-security-policy': `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
        });
        const detail = major === null
          ? 'This browser did not identify itself as Chromium-based.'
          : `This browser reports Chromium ${escapeHtml(major)}.`;
        return res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Browser not supported</title>`
          + `<style nonce="${nonce}">body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0f0d;color:#e7efe9;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}`
          + `main{max-width:460px;padding:28px 32px;background:#101613;border:1px solid #ffffff1f;border-radius:14px;box-shadow:0 12px 32px #0006}`
          + `h1{margin:0 0 10px;font-size:17px;color:#fca5a5}p{margin:0 0 10px;color:#c6d2cb}b{color:#fff}</style></head>`
          + `<body><main><h1>Isolation unavailable on this browser</h1>`
          + `<p>NullEgress requires <b>Chromium ${MIN_CHROMIUM_MAJOR} or newer</b> (Chrome, Edge, or another Chromium browser). Earlier versions are missing a fix for a network-isolation leak, so the gateway will not serve this application to them.</p>`
          + `<p>${detail} Please update your browser and try again.</p></main></body></html>`);
      }
      const frameUrl = `${service.sandboxOrigin}${app}${app.includes('?') ? '&' : '?'}${TICKET_PARAM}=${issueTicket(name, user.userName, user.sessionId)}`;
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-src ${service.sandboxOrigin}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      });
      return res.end(shell
        .replaceAll('{{NONCE}}', nonce)
        .replaceAll('{{SERVICE}}', escapeHtml(name))
        .replaceAll('{{USER}}', escapeHtml(user.userName))
        .replaceAll('{{FRAME_SRC}}', escapeHtml(frameUrl)));
    }

    if (req.method === 'POST' && match[2]) {
      if (req.headers['sec-fetch-site'] !== 'same-origin' || !req.headers['x-gw-request']) return res.writeHead(403).end();
      if (!user) return res.writeHead(401).end();
      if (!auth.allows(user.userId, name)) return res.writeHead(403).end();
      try {
        const request = JSON.parse(Buffer.from(req.headers['x-gw-request'], 'base64').toString('utf8'));
        const method = request.method;
        if (!METHODS.has(method) || !validPath(request.path) || typeof request.headers !== 'object' || request.headers === null) throw new Error('invalid');
        const headers = {};
        for (const [header, value] of Object.entries(request.headers)) {
          const lower = header.toLowerCase();
          if (typeof value !== 'string' || !/^[a-z0-9-]+$/.test(lower) || /[\r\n]/.test(value)) throw new Error('invalid');
          if (!BLOCKED_REQUEST_HEADERS.has(lower)) headers[lower] = value;
        }
        headers['x-gateway-user'] = user.userName;
        const body = await readBody(req, MAX_BODY);
        const response = await service.toMachine(method, request.path, headers, body, jarFor(user.sessionId, name));
        persistJar(user.sessionId, name);
        const safe = Object.fromEntries(Object.entries(response.headers)
          .filter(([header]) => !BLOCKED_RESPONSE_HEADERS.has(header))
          .map(([header, value]) => [header, Array.isArray(value) ? value.join(', ') : value]));
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'cache-control': 'no-store',
          'x-gw-response': Buffer.from(JSON.stringify({ status: response.status, statusText: response.statusText, headers: safe })).toString('base64'),
        });
        return res.end(response.body);
      } catch {
        if (!res.headersSent) res.writeHead(400);
        return res.end();
      }
    }
    res.writeHead(405).end();
  });

  const sandboxes = [...runtime].map(([name, service]) => http.createServer(async (req, res) => {
    const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
    if (!service.control) {
      headers['connection-allowlist'] = '()';
      headers['content-security-policy'] = `${FRAME_CSP}; sandbox allow-scripts`;
    }
    if (req.method !== 'GET' || !validPath(req.url)) return res.writeHead(404, headers).end();
    const url = new URL(req.url, 'http://x');
    const ticket = redeemTicket(url.searchParams.get(TICKET_PARAM), name);
    if (!ticket && !service.control) return res.writeHead(403, headers).end();
    url.searchParams.delete(TICKET_PARAM);
    const reqHeaders = ticket ? { 'x-gateway-user': ticket.user } : {};
    try {
      // Follow the backend's own same-host redirects for the frame document so
      // apps that enter via a redirect chain (e.g. Odoo: / -> /web -> /web/login)
      // land on a real page. Use the SAME per-(session,service) cookie jar as the
      // /gw data path, so a backend session established by an in-app login (e.g.
      // POST /web/session/authenticate via NE) is visible when the frame then
      // navigates to the logged-in page. Capped at 5 hops; never follows to a
      // different host. Control (non-ticketed) loads get a throwaway jar.
      const jar = ticket?.sessionId ? jarFor(ticket.sessionId, name) : new Map();
      let app = url.pathname + url.search;
      let response;
      for (let hop = 0; ; hop++) {
        response = await service.toMachine('GET', app, reqHeaders, Buffer.alloc(0), jar);
        const location = response.headers.location;
        if (!(response.status >= 300 && response.status < 400) || !location || hop >= 5) break;
        const next = new URL(location, `http://${service.host}`);
        if (next.host !== service.host || !validPath(next.pathname + next.search)) break;
        app = next.pathname + next.search;
      }
      if (ticket?.sessionId) persistJar(ticket.sessionId, name);
      const page = await service.packPage(response.body.toString('utf8'), new URL(app, 'http://x').pathname);
      res.writeHead(200, headers);
      res.end(page);
    } catch {
      res.writeHead(502, headers).end();
    }
  }));
  const ports = Object.values(services).map(service => service.sandboxPort);

  return {
    listen: () => Promise.all([
      new Promise((resolve, reject) => trusted.once('error', reject).listen(trustedPort, '127.0.0.1', resolve)),
      ...sandboxes.map((sandbox, index) => new Promise((resolve, reject) => sandbox.once('error', reject).listen(ports[index], '127.0.0.1', resolve))),
    ]),
    close: () => Promise.all([trusted, ...sandboxes].map(server => new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    }))),
  };
};

if (process.argv[1] === new URL(import.meta.url).pathname) {
  const { createAuth, createJarStore, openDatabase } = await import('./auth.mjs');
  const origin = process.env.PUBLIC_ORIGIN ?? 'http://localhost:8000';
  const db = openDatabase(process.env.AUTH_DB ?? new URL('./.data/auth.db', import.meta.url).pathname);
  const gateway = createGateway({
    services: JSON.parse(process.env.SERVICES ?? '{"crm":{"target":"http://127.0.0.1:8080","sandboxPort":8001}}'),
    trustedPort: Number(process.env.TRUSTED_PORT ?? 8000),
    auth: createAuth({ db, origin }),
    jarStore: createJarStore(db),
  });
  await gateway.listen();
  console.log(`Gateway: ${origin}`);
}

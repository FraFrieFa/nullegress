// NullEgress frame shim — block-all + explicit API.
//
// The isolated frame has NO ambient network access: CSP (`connect-src 'none'`,
// `form-action 'none'`, etc.) and the `Connection-Allowlist: ()` header block
// every native egress path, and this shim deliberately does NOT re-implement
// `fetch`, `XMLHttpRequest`, forms, `<img src>` or `<script src>`. The ONE way
// out is `window.NE`, an explicit generic reverse-proxy call that the frontend
// invokes on purpose. The gateway (trusted side) authenticates the user, attaches
// `x-gateway-user`, strips hop-by-hop/credential headers and forwards to the one
// backend machine. NE knows nothing about the application's routes or semantics:
// an authenticated user may do whatever the backend lets them. This shim is NOT a
// security control — it is served into the sandbox and the content can replace it.
// All enforcement lives in the headers and the gateway. See RECOMMENDATION.md.
(() => {
  // The single-use frame ticket is in the URL; scrub it so app code never sees it.
  const startUrl = new URL(location.href);
  if (startUrl.searchParams.has('__gw_ticket')) {
    startUrl.searchParams.delete('__gw_ticket');
    history.replaceState(null, '', startUrl.pathname + startUrl.search + startUrl.hash);
  }

  // --- the one egress channel: postMessage to the trusted parent shell ---------
  const pending = new Map();
  let nextId = 1;
  window.addEventListener('message', event => {
    if (event.source !== window.parent || event.data?.gw !== 1) return;
    const done = pending.get(event.data.id);
    if (!done) return;
    pending.delete(event.data.id);
    done(event.data);
  });

  const gatewayCall = (method, path, headers, body) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, reply => reply.error ? reject(new TypeError(reply.error)) : resolve(reply));
    const transfer = body instanceof ArrayBuffer ? [body] : [];
    window.parent.postMessage({ gw: 1, id, method, path, headers, body }, '*', transfer);
  });

  // Normalise a caller-supplied body into an ArrayBuffer (or null). Objects are
  // JSON-encoded; strings are UTF-8 encoded; ArrayBuffer/TypedArray pass through.
  const toBuffer = (body, headers) => {
    if (body === null || body === undefined) return { body: null, contentType: null };
    if (body instanceof ArrayBuffer) return { body: body.slice(0), contentType: null };
    if (ArrayBuffer.isView(body)) return { body: body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength), contentType: null };
    if (typeof body === 'string') return { body: new TextEncoder().encode(body).buffer, contentType: null };
    // Plain value → JSON.
    const hasType = Object.keys(headers).some(name => name.toLowerCase() === 'content-type');
    return { body: new TextEncoder().encode(JSON.stringify(body)).buffer, contentType: hasType ? null : 'application/json' };
  };

  // Decode a reply body on demand; the raw bytes stay available as `.body`.
  const wrapReply = reply => {
    const bytes = reply.body instanceof ArrayBuffer ? reply.body : new ArrayBuffer(0);
    let textCache;
    return {
      status: reply.status,
      statusText: reply.statusText ?? '',
      headers: reply.headers ?? {},
      ok: reply.status >= 200 && reply.status < 300,
      body: bytes,
      text() { return textCache ??= new TextDecoder().decode(bytes); },
      json() { return JSON.parse(this.text()); },
      blob(type) { return new Blob([bytes], { type: type ?? this.headers['content-type'] ?? '' }); },
    };
  };

  // --- the public API ----------------------------------------------------------
  // NE.request({ method, path, headers, body }) -> reply. `path` must be a
  // same-machine absolute path ("/web/dataset/call_kw?...") — not a URL. The
  // gateway decides the destination host, so the frame can only ever reach its
  // own backend. No destination, host or credential is ever supplied by the frame.
  const request = async ({ method = 'GET', path, headers = {}, body } = {}) => {
    if (typeof path !== 'string' || path[0] !== '/' || path[1] === '/') {
      throw new TypeError('NE.request: path must be an absolute same-machine path like "/api/..."');
    }
    const clean = {};
    for (const [name, value] of Object.entries(headers)) clean[String(name)] = String(value);
    const encoded = toBuffer(body, clean);
    if (encoded.contentType) clean['content-type'] = encoded.contentType;
    const reply = await gatewayCall(String(method).toUpperCase(), path, clean, encoded.body);
    return wrapReply(reply);
  };

  window.NE = {
    request,
    get: (path, headers) => request({ method: 'GET', path, headers }),
    delete: (path, headers) => request({ method: 'DELETE', path, headers }),
    post: (path, body, headers) => request({ method: 'POST', path, headers, body }),
    put: (path, body, headers) => request({ method: 'PUT', path, headers, body }),
    patch: (path, body, headers) => request({ method: 'PATCH', path, headers, body }),
  };

  // --- make the blocked paths fail loudly, not silently -------------------------
  // CSP already refuses native egress; these stubs turn the refusal into a clear
  // error so a frontend author sees "use NE.*" instead of a mystery hang. Storage
  // is kept in-memory so ordinary app code does not throw on access.
  const explain = name => () => { throw new TypeError(`${name} is blocked by NullEgress isolation; use window.NE.* instead.`); };
  try { window.fetch = explain('fetch'); } catch {}
  try { window.XMLHttpRequest = function () { explain('XMLHttpRequest')(); }; } catch {}
  try { window.WebSocket = function () { explain('WebSocket')(); }; } catch {}
  try { window.EventSource = function () { explain('EventSource')(); }; } catch {}
  try { Object.defineProperty(navigator, 'sendBeacon', { value: () => false, configurable: true }); } catch {}

  const memoryStorage = () => {
    const storage = {};
    const hide = (name, value) => Object.defineProperty(storage, name, { value, enumerable: false });
    hide('getItem', key => Object.prototype.hasOwnProperty.call(storage, key) ? storage[key] : null);
    hide('setItem', (key, value) => { storage[key] = String(value); });
    hide('removeItem', key => { delete storage[key]; });
    hide('clear', () => Object.keys(storage).forEach(key => delete storage[key]));
    hide('key', index => Object.keys(storage)[index] ?? null);
    Object.defineProperty(storage, 'length', { get: () => Object.keys(storage).length, enumerable: false });
    return storage;
  };
  const defineGlobal = (name, value) => Object.defineProperty(window, name, { value, configurable: true, writable: true });
  defineGlobal('localStorage', memoryStorage());
  defineGlobal('sessionStorage', memoryStorage());
  defineGlobal('caches', undefined);

  // Cookies stay in the frame's memory (never reach the gateway; the gateway keeps
  // the backend's real session cookies in its own jar, keyed to the NE session).
  const cookies = new Map();
  Object.defineProperty(document, 'cookie', {
    configurable: true,
    get: () => [...cookies].map(([name, value]) => `${name}=${value}`).join('; '),
    set: value => {
      const [pair, ...attributes] = String(value).split(';');
      const split = pair.indexOf('=');
      const name = pair.slice(0, split).trim();
      const expired = attributes.some(attribute => /^\s*expires=/i.test(attribute) && Date.parse(attribute.split('=')[1]) < Date.now());
      if (expired) cookies.delete(name);
      else cookies.set(name, pair.slice(split + 1));
    },
  });
})();

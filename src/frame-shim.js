(() => {
  const startUrl = new URL(location.href);
  if (startUrl.searchParams.has('__gw_ticket')) {
    startUrl.searchParams.delete('__gw_ticket');
    history.replaceState(null, '', startUrl.pathname + startUrl.search + startUrl.hash);
  }

  const pending = new Map();
  let nextId = 1;
  window.addEventListener('message', event => {
    if (event.source !== window.parent || event.data?.gw !== 1) return;
    const done = pending.get(event.data.id);
    if (!done) return;
    pending.delete(event.data.id);
    done(event.data);
  });

  const toPath = input => {
    const url = new URL(input, location.href);
    if (url.origin !== location.origin) throw new TypeError(`Blocked by isolation: ${url.href}`);
    return url.pathname + url.search;
  };

  const gatewayCall = (method, path, headers, body) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, reply => reply.error ? reject(new TypeError(reply.error)) : resolve(reply));
    window.parent.postMessage({ gw: 1, id, method, path, headers, body }, '*', body ? [body] : []);
  });
  window.secureGateway = gatewayCall;

  const bodyToBuffer = async body => {
    if (body === null || body === undefined) return null;
    if (body instanceof ArrayBuffer) return body.slice(0);
    return new Response(body).arrayBuffer();
  };

  const NativeResponse = window.Response;
  const NativeRequest = window.Request;
  window.fetch = async (input, init = {}) => {
    const request = input instanceof NativeRequest ? input : null;
    const path = toPath(request ? request.url : input);
    const headers = Object.fromEntries(new Headers(init.headers ?? request?.headers ?? {}));
    const body = init.body !== undefined ? await bodyToBuffer(init.body) : request?.body ? await request.clone().arrayBuffer() : null;
    const reply = await gatewayCall((init.method ?? request?.method ?? 'GET').toUpperCase(), path, headers, body);
    const nullBody = [101, 204, 205, 304].includes(reply.status);
    const response = new NativeResponse(nullBody ? null : reply.body, {
      status: reply.status,
      statusText: reply.statusText ?? '',
      headers: reply.headers,
    });
    Object.defineProperty(response, 'url', { value: new URL(path, location.href).href });
    return response;
  };

  class IsolatedXhr extends EventTarget {
    static UNSENT = 0;
    static OPENED = 1;
    static HEADERS_RECEIVED = 2;
    static LOADING = 3;
    static DONE = 4;
    UNSENT = 0;
    OPENED = 1;
    HEADERS_RECEIVED = 2;
    LOADING = 3;
    DONE = 4;
    readyState = 0;
    status = 0;
    statusText = '';
    response = null;
    responseText = '';
    responseType = '';
    responseURL = '';
    timeout = 0;
    withCredentials = false;
    upload = new EventTarget();
    #method = 'GET';
    #path = null;
    #openError = null;
    #headers = {};
    #responseHeaders = {};
    #generation = 0;

    open(method, url) {
      this.#generation++;
      this.#method = String(method).toUpperCase();
      this.#headers = {};
      this.#openError = null;
      try {
        this.#path = toPath(url);
      } catch (error) {
        this.#openError = error;
      }
      this.status = 0;
      this.response = null;
      this.responseText = '';
      this.#setState(1);
    }

    setRequestHeader(name, value) {
      const key = String(name).toLowerCase();
      this.#headers[key] = key in this.#headers ? `${this.#headers[key]}, ${value}` : String(value);
    }

    overrideMimeType() {}

    getResponseHeader(name) {
      return this.#responseHeaders[String(name).toLowerCase()] ?? null;
    }

    getAllResponseHeaders() {
      return Object.entries(this.#responseHeaders).map(([name, value]) => `${name}: ${value}\r\n`).join('');
    }

    abort() {
      this.#generation++;
      if (this.readyState > 0 && this.readyState < 4) this.#finish('abort');
    }

    async send(body) {
      const generation = ++this.#generation;
      if (this.#openError) return setTimeout(() => this.#finish('error'));
      let timer;
      if (this.timeout > 0) {
        timer = setTimeout(() => {
          if (generation === this.#generation) {
            this.#generation++;
            this.#finish('timeout');
          }
        }, this.timeout);
      }
      try {
        const reply = await gatewayCall(this.#method, this.#path, this.#headers, await bodyToBuffer(body));
        if (generation !== this.#generation) return;
        this.status = reply.status;
        this.statusText = reply.statusText ?? '';
        this.responseURL = new URL(this.#path, location.href).href;
        this.#responseHeaders = reply.headers ?? {};
        this.#setState(2);
        this.#setState(3);
        const type = this.#responseHeaders['content-type'] ?? '';
        const text = () => new TextDecoder().decode(reply.body);
        if (this.responseType === 'arraybuffer') this.response = reply.body;
        else if (this.responseType === 'blob') this.response = new Blob([reply.body], { type });
        else if (this.responseType === 'json') {
          try { this.response = JSON.parse(text()); } catch { this.response = null; }
        } else {
          this.responseText = text();
          this.response = this.responseText;
        }
        this.#finish('load');
      } catch {
        if (generation === this.#generation) this.#finish('error');
      } finally {
        clearTimeout(timer);
      }
    }

    #setState(state) {
      this.readyState = state;
      this.#emit('readystatechange');
    }

    #emit(type) {
      const event = new ProgressEvent(type);
      this[`on${type}`]?.call(this, event);
      this.dispatchEvent(event);
    }

    #finish(type) {
      this.#setState(4);
      this.#emit(type);
      this.#emit('loadend');
    }
  }
  window.XMLHttpRequest = IsolatedXhr;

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

  const scriptSrc = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, 'src');
  Object.defineProperty(HTMLScriptElement.prototype, 'src', {
    configurable: true,
    get() { return this.dataset.gwSrc ?? scriptSrc.get.call(this); },
    set(value) {
      this.dataset.gwSrc = value;
      window.fetch(value)
        .then(response => {
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          return response.text();
        })
        .then(code => {
          this.text = `${code}\n//# sourceURL=${new URL(value, location.href).pathname}`;
          this.dispatchEvent(new Event('load'));
        })
        .catch(() => this.dispatchEvent(new Event('error')));
    },
  });

  const fireSubmit = (form, submitter) => form.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true, submitter }));
  HTMLFormElement.prototype.requestSubmit = function (submitter) { fireSubmit(this, submitter ?? null); };
  document.addEventListener('click', event => {
    const button = event.target.closest?.('button, input[type=submit], input[type=image]');
    if (!button?.form || button.disabled || (button.tagName === 'BUTTON' && button.type !== 'submit')) return;
    event.preventDefault();
    fireSubmit(button.form, button);
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Enter' || event.defaultPrevented) return;
    const input = event.target;
    if (input.tagName !== 'INPUT' || !input.form) return;
    event.preventDefault();
    fireSubmit(input.form, input.form.querySelector('button[type=submit], button:not([type]), input[type=submit]'));
  });

  const isPassive = value => /^(data:|blob:|about:|$)/i.test(value);
  const imageUrls = new Map();
  const loadImage = image => {
    const source = image.getAttribute('src') ?? '';
    if (isPassive(source)) return;
    image.removeAttribute('src');
    let promise = imageUrls.get(source);
    if (!promise) {
      promise = window.fetch(source)
        .then(response => response.ok ? response.blob() : Promise.reject())
        .then(blob => URL.createObjectURL(blob));
      imageUrls.set(source, promise);
    }
    promise.then(url => image.setAttribute('src', url)).catch(() => image.dispatchEvent(new Event('error')));
  };
  const scan = root => {
    if (root.nodeType !== 1) return;
    if (root.tagName === 'IMG') loadImage(root);
    root.querySelectorAll?.('img[src]').forEach(loadImage);
  };
  new MutationObserver(records => {
    for (const record of records) {
      if (record.type === 'attributes') loadImage(record.target);
      else record.addedNodes.forEach(scan);
    }
  }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['src'] });
})();

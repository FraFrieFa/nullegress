# NullEgress

A small, auditable network-isolation gateway. It serves an untrusted web
application (e.g. Odoo) to authenticated users inside a locked-down browser
sandbox, so that content handling secret data **cannot exfiltrate it** — no
network egress from the sandboxed frame beyond the gateway itself.

This repository is the **shippable gateway only**. The red-team harness, attack
corpus, and sample backends live in a separate `nullegress-testkit` repo so the
reviewable surface here stays minimal.

## Trust model

- The **adversary is the untrusted service's content** (the page rendered in the
  sandbox), not the user. The user is cooperating and wants isolation.
- The **gateway host** has no outbound internet. Inbound: 443 only. Outbound: the
  Odoo host only (enforced at the systemd level via `IPAddressAllow`/`Deny`).
- The **Odoo host** is fully isolated: no internet, reachable only from the
  gateway.

## What enforces isolation

Only these four layers are security controls. Everything else (the in-frame
`window.NE` shim, the shell's status bar, any app adapter) is convenience code
the sandboxed content could replace without gaining anything.

1. **Frame headers** on every sandbox response: `sandbox allow-scripts` (opaque
   origin: no cookies, no storage, no popups, forms or top navigation), a
   block-all CSP (`default-src 'none'`, `connect-src 'none'`, images and fonts
   only as `data:`/`blob:`), and `Connection-Allowlist: ()`, which blocks
   connections CSP does not cover. The frame comes from its own origin
   (`sandboxOrigin`), separate from the shell and session cookie.
2. **The `/s/<service>/gw` endpoint**, the frame's only way out (via
   postMessage to the shell). Every request must be same-origin, carry a valid
   session and a grant for that service. The gateway alone picks the destination
   (the one configured backend), strips credential and forwarding headers, sets
   `x-gateway-user`, and keeps backend cookies in a server-side jar.
3. **systemd egress lockdown**: `IPAddressDeny=any` plus `allowedEgress`. Even a
   gateway bug cannot reach the internet. Loopback is limited to `127.0.0.1` and
   `::1` (not the `127.0.0.53` resolver), so the gateway does no DNS: `target`
   must be `http://<ip>:<port>`, which the gateway checks at startup.
4. **WebAuthn sign-in** with user verification; credentials that report
   themselves as synced or backup-eligible are refused (self-reported, not attested); invites are split across two channels.

The **Chromium version gate** (`GW_MIN_CHROMIUM`) is a safety net, not a
security boundary: `Sec-CH-UA` is self-reported, so a user can fake it. It stops
honest users on a browser that lacks a needed fix. The threat here is the page
content, which cannot change that header.

## Ports

| From | To | Port |
|---|---|---|
| Internet | NullEgress | 443 (TLS front → `listenPort`, default 8000, loopback) |
| NullEgress | Odoo | 8069 (HTTP); 8072 if using Odoo longpolling/bus |
| Odoo | Postgres | 5432 |
| NullEgress / Odoo | internet | **none** |

## Browser requirement

Isolation depends on a Chromium fix (connection-allowlist leak via a preconnect
added during navigation; present in 156, fixed in 157). The gateway **fails
closed**: it returns HTTP 403 and serves no app frame unless `Sec-CH-UA` reports
Chromium ≥ `GW_MIN_CHROMIUM` (default 157). `Sec-CH-UA` is only sent on secure
contexts, so run behind HTTPS in production.

## Install (NixOS)

```nix
{
  inputs.nullegress.url = "github:FraFrieFa/nullegress";
  # ...
  modules = [
    inputs.nullegress.nixosModules.default
    {
      services.nullegress = {
        enable = true;
        publicOrigin = "https://apps.example.com"; # WebAuthn origin; put a TLS front on 443
        allowedEgress = [ "10.0.0.2" ];             # the Odoo host — everything else denied
        services.odoo = {
          target = "http://10.0.0.2:8069";
          sandboxPort = 8001;
          sandboxOrigin = "https://odoo.sandbox.example.com"; # the app frame's own hostname
        };
      };
    }
  ];
}
```

TLS termination on 443 is intentionally left to the operator to keep this
module's audit surface small. Each service needs two hostnames on the front:

| Hostname | Forwards to |
|---|---|
| `publicOrigin` (login, shell, proxy) | `listenPort` |
| `sandboxOrigin` (the isolated app frame) | that service's `sandboxPort` |

The front must set `X-Forwarded-For` (Caddy does by default; nginx needs
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`). The gateway
trusts that header only from loopback peers and uses its last entry as the
client address for rate limiting and the audit log. A front that passes a
client-supplied header through unchanged lets clients pick their own address.

The app frame is deliberately served from a separate origin, so even if the
browser sandbox failed it could not read the session cookie or the shell. The
gateway refuses to start if `sandboxOrigin` equals `publicOrigin`, is not https
while `publicOrigin` is, or is a loopback address behind a non-local public origin.

## Administration

On NixOS the module installs `nullegress-admin`, which runs as the service's own
user against its database:

```sh
nullegress-admin invite alice odoo   # prints a link and a code; send them separately
nullegress-admin list | audit | grant <user> <service> | revoke <user> <service>
nullegress-admin revoke-credential <id> | disable <user>
```

## Run locally

```sh
nix run .#default                      # or: cargo run --release
nix run .#default -- admin <command>   # user/service administration
```

Environment: `PUBLIC_ORIGIN`, `TRUSTED_PORT`, `SERVICES` (JSON), `AUTH_DB`,
`GW_MIN_CHROMIUM`, `GW_RATE_LIMIT` (auth requests per IP per minute, default 30).

The gateway is a single Rust binary (`src/main.rs`): tokio + axum + hyper for
HTTP, rusqlite for state, webauthn-rs for WebAuthn. The HTML pages and the frame
shim are compiled into it.

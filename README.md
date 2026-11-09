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
  inputs.nullegress.url = "github:you/nullegress";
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

The app frame is deliberately served from a separate origin, so even if the
browser sandbox failed it could not read the session cookie or the shell. The
gateway refuses to start if `sandboxOrigin` equals `publicOrigin`, is not https
while `publicOrigin` is, or is a loopback address behind a non-local public origin.

## Run locally

```sh
nix run .#default        # or: npm start
npm run admin            # user/service administration
```

Environment: `PUBLIC_ORIGIN`, `TRUSTED_PORT`, `SERVICES` (JSON), `AUTH_DB`,
`GW_MIN_CHROMIUM`.

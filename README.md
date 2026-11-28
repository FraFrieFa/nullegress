# NullEgress

A network-isolation gateway. It serves an untrusted web frontend (e.g. Odoo)
inside a browser sandbox that can reach only the backends you configure,
nothing else.

- The frame is served from its own origin with `sandbox allow-scripts`, a
  block-all CSP and `Connection-Allowlist: ()`, so it has no network access of
  its own.
- Its only way out is `window.NE`, which asks the shell to send the request to
  `/s/<service>/gw`. The gateway checks the session and grant, and forwards it
  to that service's configured `http://<ip>:<port>`.
- The systemd unit denies all egress except loopback (`127.0.0.1`, `::1`) and
  `allowedEgress`, with no DNS.
- Users sign in with WebAuthn and are invited by the admin.
- Chromium only: the gateway refuses browsers below `GW_MIN_CHROMIUM` (157).

## Install (NixOS)

```nix
{
  inputs.nullegress.url = "github:FraFrieFa/nullegress";
  modules = [
    inputs.nullegress.nixosModules.default
    {
      services.nullegress = {
        enable = true;
        publicOrigin = "https://apps.example.com";
        allowedEgress = [ "10.0.0.2" ];
        services.odoo = {
          target = "http://10.0.0.2:8069";
          sandboxPort = 8001;
          sandboxOrigin = "https://odoo.sandbox.example.com";
        };
      };
    }
  ];
}
```

Put a TLS front on 443 that forwards `publicOrigin` to `listenPort` (default
8000) and each `sandboxOrigin` to its `sandboxPort`. The front must set
`X-Forwarded-For` itself, not pass the client's header through.

## Administration

```sh
nullegress-admin invite <user> <service,...>
nullegress-admin list | audit | grant <user> <service> | revoke <user> <service>
nullegress-admin revoke-credential <id> | disable <user>
```

## License

ISC

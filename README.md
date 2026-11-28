# NullEgress

A network-isolation gateway. It serves an untrusted web frontend inside a
browser sandbox that can reach only the backends you configure.

- The frame is served from its own origin with `sandbox allow-scripts`, a
  block-all CSP and `Connection-Allowlist: ()`, so it has no network access of
  its own.
- Its only way out is `window.NE`, which asks the shell to send the request to
  `/s/<service>/gw`. The gateway checks the session and grant, and forwards it
  to that service's configured `http://<ip>:<port>`.
- The systemd unit denies all egress except loopback (`127.0.0.1`, `::1`) and
  `allowedEgress`, with no DNS.
- Users sign in with WebAuthn and are invited by the admin.
- Chromium 157 or newer only (`GW_MIN_CHROMIUM`). The isolation depends on
  `Connection-Allowlist`, which Firefox and Safari ignore, so the frame would
  have full network access there. Chromium below 157 still lets a frame open a
  connection through `<link rel=preconnect>` while it navigates. Until 157
  reaches stable, this also refuses stable Chrome and Edge.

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
        services.app = {
          target = "http://10.0.0.2:8080";
          sandboxPort = 8001;
          sandboxOrigin = "https://app.sandbox.example.com";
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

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
- Current Chrome or Edge only (`GW_MIN_CHROMIUM`). The isolation depends on
  `Connection-Allowlist`, which Firefox and Safari ignore, so the frame would
  have full network access there.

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

## Backends on another machine

Run the gateway and its backends on separate machines only over an encrypted
link. `tunnel` sets up WireGuard and limits egress to the tunnel peers:

```nix
services.nullegress = {
  tunnel = {
    enable = true;
    address = "10.100.0.1/24";
    privateKeyFile = "/run/keys/nullegress-wg";
    peers.odoo = { publicKey = "..."; endpoint = "192.168.1.20:51820"; address = "10.100.0.2"; };
  };
  services.odoo.target = "http://10.100.0.2:8069";
};
```

The backend should listen only on its tunnel address and accept traffic only
from the gateway's key.

## Single sign-on

Set `ssoSecretFile` on a service to a file holding at least 32 random bytes, and
give the backend the same secret. Every request to that backend then carries

```
x-gateway-user:      <user>
x-gateway-assertion: v2.<ts>.<nonce>.<session>.<sig>
```

`sig` is HMAC-SHA256 (base64url) over
`v2\n<service>\n<user>\n<ts>\n<nonce>\n<session>\n<method>\n<path>`, and
`session` is HMAC-SHA256 over `session\n<NE session>`, so it identifies the
gateway session without revealing it. A backend should accept an assertion
only within 60 seconds of `ts` and for the request it arrived with, use each
`nonce` once for sign-in, and end its own session when a later request carries
a different `session`. The frame cannot set either header. For Odoo,
[odoo-ne-bridge](https://github.com/FraFrieFa/odoo-ne-bridge) implements this.

## Administration

```sh
nullegress-admin invite <user> <service,...>
nullegress-admin list | audit | grant <user> <service> | revoke <user> <service>
nullegress-admin revoke-credential <id> | disable <user>
```

## License

ISC

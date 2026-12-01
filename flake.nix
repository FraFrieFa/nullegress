{
  description = "NullEgress — network-isolation gateway for untrusted frontends";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
    in
    {
      packages.${system}.default = pkgs.rustPlatform.buildRustPackage {
        pname = "nullegress";
        version = "2.0.0";
        src = ./.;
        cargoLock.lockFile = ./Cargo.lock;
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.openssl pkgs.sqlite ];
      };

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.nullegress;
          tunnel = cfg.tunnel;
        in {
          options.services.nullegress = {
            enable = lib.mkEnableOption "the NullEgress isolation gateway";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              description = "The NullEgress package to run.";
            };
            publicOrigin = lib.mkOption {
              type = lib.types.str;
              example = "https://apps.example.com";
              description = "Public HTTPS origin users reach NullEgress at (used as the WebAuthn origin).";
            };
            listenPort = lib.mkOption {
              type = lib.types.port;
              default = 8000;
              description = "Loopback port the gateway listens on. Put a TLS front (443) ahead of it.";
            };
            services = lib.mkOption {
              description = "Backends to proxy. Each maps a name to the untrusted target and its sandbox port.";
              example = { crm = { target = "http://10.0.0.2:8080"; sandboxPort = 8001; sandboxOrigin = "https://crm.sandbox.example.com"; }; };
              type = lib.types.attrsOf (lib.types.submodule {
                options = {
                  target = lib.mkOption { type = lib.types.str; description = "The untrusted backend, as http://<ip>:<port>."; };
                  sandboxPort = lib.mkOption { type = lib.types.port; description = "Loopback port for this service's sandbox origin."; };
                  sandboxOrigin = lib.mkOption { type = lib.types.str; example = "https://crm.sandbox.example.com"; description = "Public HTTPS origin browsers load the app frame from. A separate hostname from publicOrigin, with a TLS front forwarding to sandboxPort."; };
                  ssoSecretFile = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null; description = "File holding a shared secret (at least 32 bytes). When set, every request to the backend carries x-gateway-assertion, an HMAC-signed statement of the signed-in user the backend can use for single sign-on."; };
                };
              });
            };
            tunnel = {
              enable = lib.mkEnableOption "a WireGuard tunnel to the backends; each peer's tunnel address is added to allowedEgress";
              interface = lib.mkOption { type = lib.types.str; default = "ne0"; };
              address = lib.mkOption { type = lib.types.str; example = "10.100.0.1/24"; description = "The gateway's address inside the tunnel."; };
              privateKeyFile = lib.mkOption { type = lib.types.path; description = "WireGuard private key of the gateway (not in the Nix store)."; };
              peers = lib.mkOption {
                default = { };
                description = "Backend hosts reached through the tunnel. Point a service's target at the peer's address.";
                type = lib.types.attrsOf (lib.types.submodule {
                  options = {
                    publicKey = lib.mkOption { type = lib.types.str; };
                    endpoint = lib.mkOption { type = lib.types.str; example = "192.168.1.20:51820"; description = "Where the peer's WireGuard listens, on the underlying network."; };
                    address = lib.mkOption { type = lib.types.str; example = "10.100.0.2"; description = "The peer's address inside the tunnel."; };
                  };
                });
              };
            };
            allowedEgress = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              example = [ "10.0.0.2" ];
              description = "IP addresses/CIDRs NullEgress is permitted to connect to (the backends). Everything else is denied.";
            };
          };

          config = lib.mkIf cfg.enable {
            services.nullegress.allowedEgress = lib.mkIf tunnel.enable (lib.mapAttrsToList (_: peer: "${peer.address}/32") tunnel.peers);
            networking.wireguard.interfaces = lib.mkIf tunnel.enable {
              ${tunnel.interface} = {
                ips = [ tunnel.address ];
                privateKeyFile = toString tunnel.privateKeyFile;
                peers = lib.mapAttrsToList (_: peer: { inherit (peer) publicKey endpoint; allowedIPs = [ "${peer.address}/32" ]; persistentKeepalive = 25; }) tunnel.peers;
              };
            };
            environment.systemPackages = [
              (pkgs.writeShellScriptBin "nullegress-admin" ''
                exec ${pkgs.systemd}/bin/systemd-run --quiet --wait --pipe --collect \
                  -p DynamicUser=yes -p User=nullegress -p StateDirectory=nullegress \
                  -E AUTH_DB=/var/lib/nullegress/auth.db -E PUBLIC_ORIGIN=${lib.escapeShellArg cfg.publicOrigin} -E SERVICES=${lib.escapeShellArg (builtins.toJSON (lib.mapAttrs (_: s: { inherit (s) target sandboxPort sandboxOrigin; }) cfg.services))} \
                  ${cfg.package}/bin/nullegress admin "$@"
              '')
            ];
            systemd.services.nullegress = {
              description = "NullEgress isolation gateway";
              wantedBy = [ "multi-user.target" ];
              after = [ "network.target" ] ++ lib.optional tunnel.enable "wireguard-${tunnel.interface}.service";
              wants = lib.optional tunnel.enable "wireguard-${tunnel.interface}.service";
              environment = {
                PUBLIC_ORIGIN = cfg.publicOrigin;
                TRUSTED_PORT = toString cfg.listenPort;
                SERVICES = builtins.toJSON (lib.mapAttrs (name: s: { inherit (s) target sandboxPort sandboxOrigin; } // lib.optionalAttrs (s.ssoSecretFile != null) { ssoSecretFile = "/run/credentials/nullegress.service/sso-${name}"; }) cfg.services);
                AUTH_DB = "/var/lib/nullegress/auth.db";
              };
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/nullegress";
                LoadCredential = lib.mapAttrsToList (name: s: "sso-${name}:${toString s.ssoSecretFile}") (lib.filterAttrs (_: s: s.ssoSecretFile != null) cfg.services);
                DynamicUser = true;
                StateDirectory = "nullegress";
                WorkingDirectory = "/var/lib/nullegress";
                Restart = "on-failure";

                NoNewPrivileges = true;
                ProtectSystem = "strict";
                ProtectHome = true;
                PrivateTmp = true;
                PrivateDevices = true;
                ProtectKernelTunables = true;
                ProtectKernelModules = true;
                ProtectControlGroups = true;
                RestrictNamespaces = true;
                RestrictRealtime = true;
                RestrictSUIDSGID = true;
                LockPersonality = true;
                MemoryDenyWriteExecute = true;
                SystemCallArchitectures = "native";
                RestrictAddressFamilies = [ "AF_INET" "AF_INET6" ];
                CapabilityBoundingSet = "";
                IPAddressDeny = "any";
                IPAddressAllow = [ "127.0.0.1/32" "::1/128" ] ++ cfg.allowedEgress;
              };
            };
            assertions = [{
              assertion = cfg.allowedEgress != [ ];
              message = "services.nullegress.allowedEgress must list the backend hosts; otherwise the gateway can reach nothing.";
            }];
          };
        };

      devShells.${system}.default = pkgs.mkShell { packages = [ pkgs.cargo pkgs.rustc pkgs.clippy pkgs.pkg-config pkgs.openssl ]; };
    };
}

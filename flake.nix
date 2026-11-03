{
  description = "NullEgress — network-isolation gateway for untrusted frontends";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
    in
    {
      packages.${system}.default = pkgs.buildNpmPackage {
        pname = "nullegress";
        version = "1.0.0";
        src = ./.;
        npmDepsHash = "sha256-DXQnMsK8c5u0wtqPvMjuFioV0csdboSnFxqmzeHN/tw=";
        dontNpmBuild = true;
        # Pure install of runtime deps + source; the service is run with `node src/gateway.mjs`.
        installPhase = ''
          runHook preInstall
          mkdir -p $out/lib/nullegress
          cp -r src package.json node_modules $out/lib/nullegress/
          makeWrapper ${pkgs.nodejs}/bin/node $out/bin/nullegress \
            --add-flags $out/lib/nullegress/src/gateway.mjs
          makeWrapper ${pkgs.nodejs}/bin/node $out/bin/nullegress-admin \
            --add-flags $out/lib/nullegress/src/admin.mjs
          runHook postInstall
        '';
        nativeBuildInputs = [ pkgs.makeWrapper ];
      };

      nixosModules.default = { config, lib, pkgs, ... }:
        let cfg = config.services.nullegress;
        in {
          options.services.nullegress = {
            enable = lib.mkEnableOption "the NullEgress isolation gateway";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.default;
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
              example = { crm = { target = "http://10.0.0.2:8069"; sandboxPort = 8001; }; };
              type = lib.types.attrsOf (lib.types.submodule {
                options = {
                  target = lib.mkOption { type = lib.types.str; description = "Upstream URL of the untrusted service (e.g. Odoo)."; };
                  sandboxPort = lib.mkOption { type = lib.types.port; description = "Loopback port for this service's sandbox origin."; };
                };
              });
            };
            # Service-level egress lockdown: NullEgress may reach ONLY these hosts
            # (plus loopback). Set to the Odoo machine's address. Empty = no allow,
            # so set this in production. Enforced via systemd IPAddressAllow/Deny.
            allowedEgress = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              example = [ "10.0.0.2" ];
              description = "IP addresses/CIDRs NullEgress is permitted to connect to (the Odoo host). Everything else is denied.";
            };
          };

          config = lib.mkIf cfg.enable {
            systemd.services.nullegress = {
              description = "NullEgress isolation gateway";
              wantedBy = [ "multi-user.target" ];
              after = [ "network.target" ];
              environment = {
                PUBLIC_ORIGIN = cfg.publicOrigin;
                TRUSTED_PORT = toString cfg.listenPort;
                SERVICES = builtins.toJSON (lib.mapAttrs (_: s: { inherit (s) target sandboxPort; }) cfg.services);
                AUTH_DB = "/var/lib/nullegress/auth.db";
              };
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/nullegress";
                DynamicUser = true;
                StateDirectory = "nullegress";
                WorkingDirectory = "/var/lib/nullegress";
                Restart = "on-failure";

                # Hardening — small, reviewable, fail-closed.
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
                # NOTE: MemoryDenyWriteExecute is intentionally NOT set — V8's JIT
                # needs W->X page transitions, so it would crash Node on startup
                # (caught by checks.integration).
                SystemCallArchitectures = "native";
                RestrictAddressFamilies = [ "AF_INET" "AF_INET6" ];
                CapabilityBoundingSet = "";
                # Egress allow-list: loopback + the configured Odoo host(s) only.
                IPAddressDeny = "any";
                IPAddressAllow = [ "localhost" ] ++ cfg.allowedEgress;
              };
            };
            assertions = [{
              assertion = cfg.allowedEgress != [ ];
              message = "services.nullegress.allowedEgress must list the Odoo host; otherwise the gateway can reach nothing.";
            }];
          };
        };

      devShells.${system}.default = pkgs.mkShell { packages = [ pkgs.nodejs ]; };

      # Two-node integration test of the deployable shape: a gateway node running
      # the NixOS module, and an isolated "odoo" backend. Proves the module boots,
      # wires the service, serves the login redirect, reaches the backend over the
      # internal link, and carries the egress-lockdown directives. Run:
      #   nix build .#checks.x86_64-linux.integration
      checks.${system}.integration = pkgs.testers.runNixOSTest {
        name = "nullegress-integration";
        nodes = {
          gateway = { ... }: {
            imports = [ self.nixosModules.default ];
            services.nullegress = {
              enable = true;
              publicOrigin = "https://gateway"; # WebAuthn RP origin must be https; the service still listens on http at listenPort locally
              listenPort = 8000;
              allowedEgress = [ "192.168.1.0/24" ]; # the test subnet (the Odoo host in production)
              services.odoo = { target = "http://odoo:8069"; sandboxPort = 8001; };
            };
            networking.firewall.allowedTCPPorts = [ 8000 ];
          };
          odoo = { pkgs, ... }: {
            networking.firewall.allowedTCPPorts = [ 8069 ];
            systemd.tmpfiles.rules = [ "f /srv/index.html 0644 root root - ODOO-SECRET-DATA" ];
            systemd.services.odoo-stub = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8069 --directory /srv";
            };
          };
        };
        testScript = ''
          start_all()
          gateway.wait_for_unit("nullegress.service")
          gateway.wait_for_open_port(8000)
          odoo.wait_for_unit("odoo-stub.service")
          odoo.wait_for_open_port(8069)

          # Unknown service -> 404; known service, unauthenticated -> 302 to login.
          gateway.succeed("curl -sf -o /dev/null -w '%{http_code}' http://localhost:8000/s/nope/ | grep -qx 404 || curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/s/nope/ | grep -qx 404")
          gateway.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/s/odoo/ | grep -qx 302")

          # Internal link works: the gateway host can reach the isolated backend.
          gateway.succeed("curl -s http://odoo:8069/ | grep -q ODOO-SECRET-DATA")

          # Egress lockdown is enforced on the service unit. systemd expands
          # "any" to 0.0.0.0/0 ::/0 and "localhost" to 127.0.0.0/8 ::1/128.
          gateway.succeed("systemctl show nullegress.service -p IPAddressDeny | grep -q '0.0.0.0/0'")
          gateway.succeed("systemctl show nullegress.service -p IPAddressAllow | grep -q '192.168.1.0/24'")
          gateway.succeed("systemctl show nullegress.service -p IPAddressAllow | grep -q '127.0.0.0/8'")

          # The service runs unprivileged and hardened.
          gateway.succeed("systemctl show nullegress.service -p DynamicUser | grep -qi yes")
          gateway.succeed("systemctl show nullegress.service -p NoNewPrivileges | grep -qi yes")
        '';
      };
    };
}

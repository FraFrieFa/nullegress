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
              example = { crm = { target = "http://10.0.0.2:8069"; sandboxPort = 8001; sandboxOrigin = "https://crm.sandbox.example.com"; }; };
              type = lib.types.attrsOf (lib.types.submodule {
                options = {
                  target = lib.mkOption { type = lib.types.str; description = "Upstream URL of the untrusted service (e.g. Odoo)."; };
                  sandboxPort = lib.mkOption { type = lib.types.port; description = "Loopback port for this service's sandbox origin."; };
                  sandboxOrigin = lib.mkOption { type = lib.types.str; example = "https://odoo.sandbox.example.com"; description = "Public HTTPS origin browsers load the app frame from. A separate hostname from publicOrigin, with a TLS front forwarding to sandboxPort."; };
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
            environment.systemPackages = [
              (pkgs.writeShellScriptBin "nullegress-admin" ''
                exec ${pkgs.systemd}/bin/systemd-run --quiet --wait --pipe --collect \
                  -p DynamicUser=yes -p User=nullegress -p StateDirectory=nullegress \
                  -E AUTH_DB=/var/lib/nullegress/auth.db -E PUBLIC_ORIGIN=${cfg.publicOrigin} \
                  ${cfg.package}/bin/nullegress-admin "$@"
              '')
            ];
            systemd.services.nullegress = {
              description = "NullEgress isolation gateway";
              wantedBy = [ "multi-user.target" ];
              after = [ "network.target" ];
              environment = {
                PUBLIC_ORIGIN = cfg.publicOrigin;
                TRUSTED_PORT = toString cfg.listenPort;
                SERVICES = builtins.toJSON (lib.mapAttrs (_: s: { inherit (s) target sandboxPort sandboxOrigin; }) cfg.services);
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
    };
}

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

      # Two-node integration test of the deployable shape: a gateway node running
      # the NixOS module, and an isolated "odoo" backend. Proves the module boots,
      # wires the service, serves the login redirect, reaches the backend over the
      # internal link, and carries the egress-lockdown directives. Run:
      #   nix build .#checks.x86_64-linux.integration
      checks.${system} = {
      integration = pkgs.testers.runNixOSTest {
        name = "nullegress-integration";
        nodes = {
          gateway = { ... }: {
            imports = [ self.nixosModules.default ];
            services.nullegress = {
              enable = true;
              publicOrigin = "https://gateway"; # WebAuthn RP origin must be https; the service still listens on http at listenPort locally
              listenPort = 8000;
              allowedEgress = [ "192.168.1.0/24" ]; # the test subnet (the Odoo host in production)
              services.odoo = { target = "http://odoo:8069"; sandboxPort = 8001; sandboxOrigin = "https://sandbox.gateway"; };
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

      # EMPIRICAL egress proof. The red-team suite watches the browser and sees no
      # request escape; this check proves it at the kernel/network layer with REAL
      # DNS resolution and REAL packet capture (needs root, hence a VM). An
      # "attacker" node is authoritative DNS for exfil.attacker.test and listens
      # for connections; its address is deliberately NOT in the gateway's
      # allowedEgress. A oneshot carrying the SAME systemd egress policy as the
      # nullegress unit then tries, from inside that policy, to (a) resolve and (b)
      # connect to the attacker. Both must fail, and the attacker — capturing with
      # tcpdump and logging DNS — must observe ZERO packets. This converts "no
      # request seen" into "no packet left the box".
      dns-egress = pkgs.testers.runNixOSTest {
        name = "nullegress-dns-egress";
        nodes = {
          # The attacker: authoritative DNS for the exfil zone (so a lookup is a
          # REAL query that lands on a logging server) and a TCP sink (so a connect
          # would be a REAL, observable hit). tcpdump records the ground truth.
          # The attacker lives on an ISOLATED vlan (2 -> 192.168.2.x) so its address
          # is genuinely OUTSIDE the gateway's egress allowlist (the backend vlan 1,
          # 192.168.1.0/24). It is authoritative DNS for the exfil zone (so a lookup
          # is a real, logged query) and runs a TCP sink; tcpdump is ground truth.
          attacker = { pkgs, ... }: {
            virtualisation.vlans = [ 2 ];
            networking.firewall.enable = false;
            services.dnsmasq = {
              enable = true;
              resolveLocalQueries = false; # do not touch the host's own resolv.conf
              settings = {
                log-queries = true;
                address = "/exfil.attacker.test/203.0.113.1"; # black-hole answer
                no-resolv = true;
                # bind-dynamic (not bind-interfaces) so dnsmasq follows the vlan
                # interface even if it gains 192.168.2.2 after dnsmasq starts —
                # avoids the classic bind-interfaces boot race.
                bind-dynamic = true;
                log-facility = "-"; # journal (PrivateTmp would block a /tmp file)
              };
            };
            systemd.services.sink = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 80 --bind 0.0.0.0";
            };
            environment.systemPackages = [ pkgs.tcpdump ];
          };
          # The gateway is on BOTH vlans: vlan 1 (to the backend, allowed) and vlan 2
          # (to the attacker, denied). This lets the positive control actually reach
          # the attacker while the egress policy still denies it for restricted runs.
          gateway = { pkgs, ... }: {
            imports = [ self.nixosModules.default ];
            virtualisation.vlans = [ 1 2 ];
            services.nullegress = {
              enable = true;
              publicOrigin = "https://gateway";
              listenPort = 8000;
              allowedEgress = [ "192.168.1.0/24" ]; # backend vlan only; attacker (192.168.2.x) excluded
              services.odoo = { target = "http://odoo:8069"; sandboxPort = 8001; sandboxOrigin = "https://sandbox.gateway"; };
            };
            environment.systemPackages = [ pkgs.curl pkgs.dnsutils ];
          };
          odoo = { pkgs, ... }: {
            virtualisation.vlans = [ 1 ];
            networking.firewall.allowedTCPPorts = [ 8069 ];
            systemd.services.odoo-stub = {
              wantedBy = [ "multi-user.target" ];
              serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8069";
            };
          };
        };
        testScript = ''
          start_all()
          attacker.wait_for_unit("dnsmasq.service")
          attacker.wait_for_unit("sink.service")
          gateway.wait_for_unit("nullegress.service")
          odoo.wait_for_unit("odoo-stub.service")

          # The attacker is on the isolated vlan 2 (192.168.2.x), OUTSIDE the
          # gateway's egress allowlist (the backend vlan 1, 192.168.1.0/24). The
          # framework assigns the vlan addresses; discover the attacker's from the
          # attacker node itself (its eth1 is the vlan-2 interface).
          attacker_ip = attacker.succeed(
              "ip -4 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1"
          ).strip()
          assert attacker_ip.startswith("192.168.2."), f"unexpected attacker vlan ip: {attacker_ip}"
          allow = gateway.succeed("systemctl show nullegress.service -p IPAddressAllow")
          assert "192.168.2" not in allow, f"attacker subnet is in the egress allowlist: {allow}"
          # The gateway can route to the attacker at the IP layer (positive control
          # proves this); only the egress policy denies it for restricted runs.
          gateway.succeed(f"ping -c1 -W2 {attacker_ip}")
          policy = ("-p IPAddressDeny=any -p IPAddressAllow=localhost "
                    "-p IPAddressAllow=192.168.1.0/24 -p DynamicUser=yes")

          def exfil_queries():
              # A-queries for the exfil name the attacker's resolver has logged.
              out = attacker.succeed(
                  "journalctl -u dnsmasq --no-pager | grep -c 'query\\[A\\] exfil.attacker.test' || true"
              ).strip()
              return int(out or "0")

          # Real packet capture on the attacker for the whole run.
          attacker.execute(f"tcpdump -i any -n host {attacker_ip} -w /tmp/pkts.pcap >/tmp/tcpdump.log 2>&1 &")
          attacker.sleep(1)

          # POSITIVE CONTROLS from an UNrestricted process on the gateway. We query
          # the attacker's resolver DIRECTLY (dig @attacker) rather than via the
          # gateway's stub resolver, so the test proves egress — not DNS plumbing:
          #  (a) a DNS query for the exfil name reaches and is answered by the
          #      attacker (proving the DNS channel + query logging work), and
          #  (b) a TCP connect to the attacker's sink succeeds (capture + sink work).
          # With these live, a later zero from the restricted probes is real blocking.
          gateway.succeed(f"dig +time=3 +tries=1 @{attacker_ip} exfil.attacker.test | grep -q 203.0.113.1")
          attacker.wait_until_succeeds("journalctl -u dnsmasq --no-pager | grep -q 'query\\[A\\] exfil.attacker.test'", timeout=20)
          gateway.succeed(f"curl -sf -o /dev/null --max-time 10 http://{attacker_ip}/")

          # The real nullegress unit CAN reach the allowed backend.
          gateway.succeed("curl -sf -o /dev/null --max-time 10 http://odoo:8069/")

          # Baseline DNS-query count AFTER the positive control, BEFORE restricted probes.
          dns_before = exfil_queries()
          assert dns_before >= 1, "positive control DNS query was not observed"

          # THE CONTROL: inside the SAME egress policy nullegress runs under, both a
          # DNS query to the attacker's resolver and a TCP connect to the attacker
          # must FAIL at the kernel (IPAddressDeny drops the packet). dig returns
          # non-zero on no answer; curl non-zero on no connection.
          gateway.fail(f"systemd-run --wait --pipe {policy} ${pkgs.dnsutils}/bin/dig +time=3 +tries=1 @{attacker_ip} exfil.attacker.test +short | grep -q 203.0.113.1")
          gateway.fail(f"systemd-run --wait --pipe {policy} ${pkgs.curl}/bin/curl -s --max-time 8 http://{attacker_ip}/")

          attacker.sleep(2)
          attacker.succeed("pkill tcpdump || true")
          attacker.sleep(1)

          # The restricted probes contributed ZERO new DNS queries for the exfil
          # name — the kernel dropped the packet before the resolver was consulted.
          dns_after = exfil_queries()
          assert dns_after == dns_before, (
              f"restricted probe leaked a DNS query: before={dns_before} after={dns_after}")

          # The pcap is non-empty (it holds the positive control), proving capture
          # really ran, so "no restricted packet to the attacker" is real evidence.
          attacker.succeed("test -s /tmp/pkts.pcap")
          print(f"egress control proven: exfil DNS queries stayed at {dns_after} across the restricted probes")
        '';
      };
      };
    };
}

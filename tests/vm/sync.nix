# SPDX-FileCopyrightText: 2026 The weft authors
# SPDX-License-Identifier: MIT
#
# Document sync over Zenoh between two machines (weft-design docs/15 §3.2, docs/20 §1), with
# the shipped units (decider, executor, sync). The gateway gets the L1 fixture documents from a
# USB stick; the device has no stick and must converge over the network alone:
#
#   1. the device applies the configuration and installs the artifact it got from the gateway;
#   2. with the device's link down, the gateway gets stick 2 (fleet v2 and a forged document);
#      once the link is back the device catches up (anti-entropy), and the forged document,
#      which the gateway's decider rejected, never reaches it;
#   3. every link is mutual TLS with certificates from the tenant's CA (T5): a third machine
#      with a certificate from another CA gets nothing; the gateway collects the device's
#      reported state.
#
#   nix build .#checks.x86_64-linux.sync-vm --override-input weft-verifier 'git+file:../weft-verifier?shallow=1' -L
{
  pkgs,
  weft-agent,
  fixtures,
}:
let
  stick =
    name: label:
    pkgs.runCommand "weft-${name}.img"
      {
        nativeBuildInputs = [
          pkgs.dosfstools
          pkgs.mtools
        ];
      }
      ''
        truncate -s 4M $out
        mkfs.vfat -n ${label} $out
        for f in ${fixtures}/${name}/*; do mcopy -i $out "$f" ::/; done
      '';
  # The tenant's CA and one certificate per node (named after its host), plus an outsider's.
  pki =
    pkgs.runCommand "weft-sync-pki"
      {
        nativeBuildInputs = [ pkgs.openssl ];
      }
      ''
        mkdir -p $out
        cd $out
        ca() {
          openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
            -subj "/CN=$1" -keyout $1-ca.key -out $1-ca.crt
        }
        node() {
          openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
            -keyout $2.key -out $2.csr
          printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\n' $2 > $2.ext
          openssl x509 -req -in $2.csr -CA $1-ca.crt -CAkey $1-ca.key -CAcreateserial \
            -days 3650 -extfile $2.ext -out $2.crt
        }
        ca acme
        ca outsider
        node acme gateway
        node acme device
        node outsider intruder
      '';

  installHook = pkgs.writeShellScript "weft-install" ''
    echo "$WEFT_COMPONENT $WEFT_ARTIFACT" >> /var/log/weft-installs.log
    sync /var/log/weft-installs.log
  '';

  # Everything a node needs; `inbox` adds the USB stick, `sync` the network arguments.
  node =
    {
      name,
      sync,
      ca ? "acme",
      sticks ? [ ],
    }:
    { ... }:
    {
      virtualisation.memorySize = 1024;
      virtualisation.qemu.options = map (
        s: "-drive file=${stick s.dir s.label},format=raw,if=virtio,readonly=on"
      ) sticks;
      users.users.weft = {
        isSystemUser = true;
        group = "weft";
      };
      users.groups.weft = { };
      systemd.packages = [ weft-agent ];
      systemd.services.weft-executor.wantedBy = [ "multi-user.target" ];
      systemd.services.weft-decider.wantedBy = [ "multi-user.target" ];
      systemd.services.weft-sync.wantedBy = [ "multi-user.target" ];
      systemd.tmpfiles.rules = [
        "d /etc/weft/config 0755 root root -"
        "d /media/weft-usb 0755 root root -"
      ];
      networking.firewall.allowedTCPPorts = [ 7447 ];
      environment.etc."weft/anchors/root.pub".source = "${fixtures}/root.pub";
      environment.etc."weft/decider.env".text = ''
        WEFT_TENANT=acme
        WEFT_DECIDER_ARGS=--name ${name} --anchor /etc/weft/anchors/root.pub --label line=l1 --inbox /media/weft-usb --inbox /var/lib/weft/net-inbox --interval 1
      '';
      environment.etc."weft/executor.env".text = ''
        WEFT_CONFIG_DIR=/etc/weft/config
        WEFT_ON_INSTALL=${installHook}
      '';
      environment.etc."weft/sync.env".text = ''
        WEFT_TENANT=acme
        WEFT_SYNC_ARGS=--name ${name} --interval 1 --tls-ca /etc/weft/tls/ca.crt --tls-cert /etc/weft/tls/node.crt --tls-key /etc/weft/tls/node.key ${sync}
      '';
      environment.etc."weft/tls/ca.crt".source = "${pki}/${ca}-ca.crt";
      environment.etc."weft/tls/node.crt".source = "${pki}/${name}.crt";
      environment.etc."weft/tls/node.key" = {
        source = "${pki}/${name}.key";
        mode = "0400";
        user = "weft";
      };
      environment.systemPackages = [
        pkgs.jq
        pkgs.netcat
      ];
    };
in
pkgs.testers.runNixOSTest {
  name = "weft-sync";

  nodes.gateway = node {
    name = "gateway";
    sync = "--listen tls/0.0.0.0:7447 --collect-reports /var/lib/weft-reports";
    sticks = [
      {
        dir = "stick1";
        label = "WEFT1";
      }
      {
        dir = "stick2";
        label = "WEFT2";
      }
    ];
  };
  nodes.device = node {
    name = "device";
    sync = "--connect tls/gateway:7447";
  };
  # The same tenant and anchor, but its certificate comes from another CA.
  nodes.intruder = node {
    name = "intruder";
    ca = "outsider";
    sync = "--connect tls/gateway:7447";
  };

  testScript = ''
    import hashlib, json

    ARTIFACT = "a1" * 32
    forged = hashlib.sha256(open("${fixtures}/stick2/forged.cose", "rb").read()).hexdigest()

    def config(m):
        return json.loads(m.succeed("cat /etc/weft/config/app.json"))

    def insert_stick(m, label):
        m.succeed("systemctl stop weft-decider")
        m.succeed("umount /media/weft-usb || true")
        m.succeed(f"mount -o ro /dev/disk/by-label/{label} /media/weft-usb")
        m.succeed("systemctl start weft-decider")

    def diagnose():
        for m in [gateway, device]:
            for cmd in [
                "cat /var/lib/weft/outbox/report.json",
                "ls -la /var/lib/weft/documents /var/lib/weft/net-inbox",
                "journalctl -u weft-sync --no-pager | tail -20",
            ]:
                m.log(f"{m.name}$ {cmd}\n{m.execute(cmd)[1]}")

    start_all()
    for m in [gateway, device, intruder]:
        m.wait_for_unit("weft-sync.service")
        m.wait_for_unit("weft-decider.service")

    try:
        with subtest("the device converges over the network alone"):
            insert_stick(gateway, "WEFT1")
            gateway.wait_until_succeeds("jq -e '.limit == 10' /etc/weft/config/app.json", timeout=60)
            device.wait_until_succeeds("jq -e '.limit == 10 and .rate == 5' /etc/weft/config/app.json", timeout=90)
            assert config(device) == config(gateway) == {"limit": 10, "rate": 5}, config(device)
            device.wait_until_succeeds("test -s /var/log/weft-installs.log", timeout=30)
            assert device.succeed("cat /var/log/weft-installs.log").split() == ["app", ARTIFACT]
            report = json.loads(device.succeed("cat /var/lib/weft/outbox/report.json"))
            assert report["failed"] == [] and report["conflicts"] == [], report
            # Delivered documents leave the network inbox once the decider stored them.
            device.wait_until_succeeds("test -z \"$(ls /var/lib/weft/net-inbox)\"", timeout=30)

        with subtest("mutual TLS: a node with a foreign certificate gets nothing"):
            # The network path is open (plain TCP to the port works), so what keeps the
            # intruder out is the TLS handshake.
            intruder.succeed("nc -z -w 3 gateway 7447")
            intruder.succeed("test ! -e /etc/weft/config/app.json")
            assert intruder.succeed("ls /var/lib/weft/documents").split() == [], "intruder got documents"

        with subtest("the gateway collects the device's reported state"):
            gateway.wait_until_succeeds(
                f"jq -e '.node == \"device\" and .installed.app == \"{ARTIFACT}\"' /var/lib/weft-reports/device.json",
                timeout=60,
            )
            gateway.fail("test -e /var/lib/weft-reports/intruder.json")
            gateway.fail("test -e /var/lib/weft-reports/gateway.json")

        with subtest("the sync process is sandboxed"):
            pid = device.succeed("systemctl show -p MainPID --value weft-sync").strip()
            status = device.succeed(f"cat /proc/{pid}/status")
            assert "NoNewPrivs:\t1" in status, status
            device.fail(f"nsenter -t {pid} -m -- touch /var/lib/weft/documents/x")
            device.fail(f"nsenter -t {pid} -m -- touch /etc/weft/x")

        with subtest("partitioned, then caught up; the forged document never arrives"):
            device.succeed("ip link set eth1 down")
            insert_stick(gateway, "WEFT2")
            gateway.wait_until_succeeds("jq -e '.rate == 7' /etc/weft/config/app.json", timeout=60)
            gateway.wait_until_succeeds(
                f"jq -e '.quarantined | index(\"{forged}\")' /var/lib/weft/outbox/report.json", timeout=30
            )
            assert config(device)["rate"] == 5, config(device)
            device.succeed("ip link set eth1 up")
            device.wait_until_succeeds("jq -e '.rate == 7' /etc/weft/config/app.json", timeout=120)
            device.succeed(f"test ! -e /var/lib/weft/documents/{forged}")
            device.succeed(f"test ! -e /var/lib/weft/net-inbox/{forged}.cose")
            report = json.loads(device.succeed("cat /var/lib/weft/outbox/report.json"))
            assert forged not in report["quarantined"], report
            # Installed once, over the network, never again.
            assert device.succeed("cat /var/log/weft-installs.log").split() == ["app", ARTIFACT]
            # The collected report follows the device's state: the new configuration's hash.
            applied = json.loads(device.succeed("cat /var/lib/weft/outbox/report.json"))["applied_config"]["app"]
            gateway.wait_until_succeeds(
                f"jq -e '.applied_config.app == \"{applied}\"' /var/lib/weft-reports/device.json",
                timeout=60,
            )
            assert intruder.succeed("ls /var/lib/weft/documents").split() == [], "intruder got documents"
    except Exception:
        diagnose()
        raise
  '';
}

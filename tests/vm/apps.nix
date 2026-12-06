# SPDX-FileCopyrightText: 2026 The weft authors
# SPDX-License-Identifier: MIT
#
# Apps through Podman and Quadlet, end to end (weft-design docs/08, AGT-029): the shipped
# units, real Podman, image archives Nix builds and deployments signed for them at build time
# with weft-cli. One stick per step:
#
#   1. version 1, no grants: runs sandboxed (read-only root, no capabilities, no network), its
#      signed configuration mounted read-only at /config;
#   2. version 2 with tier:1 and vol:data: writes into the shared volume; survives a reboot; a
#      new configuration reaches the running app (restarted to read it);
#   3. version 3 crashes: rolled back to version 2, failed for good, held;
#   4. version 4 with a grant this executor does not implement (hw:): refused, nothing starts;
#   5. absent: the app, its unit and its images are gone.
#
#   nix build .#checks.x86_64-linux.apps-vm --override-input weft-verifier 'git+file:../weft-verifier?shallow=1' --override-input weft-cli 'git+file:../weft-cli?shallow=1' -L
{
  pkgs,
  weft-agent,
  weft-cli,
}:
let
  # A docker-archive image with BusyBox running `script`.
  image =
    tag: script:
    pkgs.dockerTools.buildImage {
      name = "pump";
      inherit tag;
      copyToRoot = [ pkgs.busybox ];
      config.Cmd = [
        "/bin/sh"
        "-c"
        script
      ];
    };
  v1 = image "v1" "echo pump v1 running; while :; do sleep 1; done";
  v2 = image "v2" "echo v2 > /vol/data/hello && while :; do sleep 1; done";
  crashing = image "v3" "echo pump v3 crashes; exit 1";

  # Keys and deployments, signed at build time for the archives above.
  docs =
    pkgs.runCommand "weft-apps-docs"
      {
        nativeBuildInputs = [ weft-cli ];
      }
      ''
        mkdir -p $out
        weft key new $out/root
        deploy() {
          stick=$1; shift
          mkdir -p $out/$stick/artifacts
          weft deploy --tenant acme --key $out/root.key --priority fleet --component app/pump \
            --issued-at 1 --out $out/$stick/deploy.cose "$@"
        }
        configure() {
          stick=$1; version=$2; values=$3
          echo "$values" > values.json
          weft config --tenant acme --key $out/root.key --priority fleet --component app/pump \
            --issued-at 1 --version $version --values values.json --out $out/$stick/config.cose
        }
        deploy stick1 --version 1 --artifact @${v1}
        configure stick1 1 '{"greeting": "hello"}'
        cp ${v1} $out/stick1/artifacts/
        deploy stick2 --version 2 --artifact @${v2} --grant tier:1 --grant vol:data
        configure stick2 2 '{"greeting": "hi"}'
        cp ${v2} $out/stick2/artifacts/
        deploy stick3 --version 3 --artifact @${crashing}
        cp ${crashing} $out/stick3/artifacts/
        deploy stick4 --version 4 --artifact @${v1} --grant hw:led.status
        cp ${v1} $out/stick4/artifacts/
        deploy stick5 --version 5 --absent
      '';

  stick =
    name: label:
    pkgs.runCommand "weft-apps-${name}.img"
      {
        nativeBuildInputs = [
          pkgs.dosfstools
          pkgs.mtools
        ];
      }
      ''
        truncate -s 64M $out
        mkfs.vfat -n ${label} $out
        mcopy -s -i $out ${docs}/${name}/* ::/
      '';
in
pkgs.testers.runNixOSTest {
  name = "weft-apps";

  nodes.device =
    { config, ... }:
    {
      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 4096;
      virtualisation.qemu.options = map (
        n: "-drive file=${stick "stick${toString n}" "APPS${toString n}"},format=raw,if=virtio,readonly=on"
      ) [ 1 2 3 4 5 ];
      virtualisation.fileSystems."/media/weft-usb" = {
        device = "/dev/disk/by-label/APPS1";
        fsType = "vfat";
        options = [
          "ro"
          "nofail"
        ];
      };

      # Also installs Quadlet's generator (through systemd.packages), which turns
      # /etc/containers/systemd/*.container into services.
      virtualisation.podman.enable = true;

      users.users.weft = {
        isSystemUser = true;
        group = "weft";
      };
      users.groups.weft = { };
      systemd.packages = [ weft-agent ];
      systemd.services.weft-executor.wantedBy = [ "multi-user.target" ];
      systemd.services.weft-decider.wantedBy = [ "multi-user.target" ];
      systemd.tmpfiles.rules = [ "d /etc/containers/systemd 0755 root root -" ];

      environment.etc."weft/anchors/root.pub".source = "${docs}/root.pub";
      environment.etc."weft/decider.env".text = ''
        WEFT_TENANT=acme
        WEFT_DECIDER_ARGS=--name vm --anchor /etc/weft/anchors/root.pub --inbox /media/weft-usb --interval 1
      '';
      environment.etc."weft/executor.env".text = ''
        WEFT_CONFIG_DIR=/etc/weft/config
        WEFT_APP_PREFIX=app/
        WEFT_ARTIFACT_SOURCES=/media/weft-usb/artifacts
        WEFT_PODMAN=${config.virtualisation.podman.package}/bin/podman
        WEFT_SYSTEMCTL=${config.systemd.package}/bin/systemctl
        WEFT_APP_HEALTHY_AFTER=3
      '';
      environment.systemPackages = [ pkgs.jq ];
    };

  testScript = ''
    import hashlib, json, time

    def digest(path):
        return hashlib.sha256(open(path, "rb").read()).hexdigest()

    V1, V2, V3 = digest("${v1}"), digest("${v2}"), digest("${crashing}")
    UNIT = "/etc/containers/systemd/weft-pump.container"

    def report():
        return json.loads(device.succeed("cat /var/lib/weft/outbox/report.json"))

    def installed():
        return report()["installed"].get("app/pump")

    def insert_stick(n):
        device.succeed("systemctl stop weft-decider")
        device.succeed("umount /media/weft-usb || true")
        device.succeed(f"mount -o ro /dev/disk/by-label/APPS{n} /media/weft-usb")
        device.succeed("systemctl start weft-decider")

    def wait_installed(want, timeout=180):
        device.wait_until_succeeds(
            f"jq -e '.installed[\"app/pump\"] == \"{want}\"' /var/lib/weft/outbox/report.json",
            timeout=timeout,
        )

    def wait_failed(text, timeout=180):
        device.wait_until_succeeds(
            "jq -e '[.failed[] | select(.permanent and (.error | contains(\"" + text + "\")))] | length > 0' "
            "/var/lib/weft/outbox/report.json",
            timeout=timeout,
        )

    def running_image():
        return device.succeed("podman inspect weft-pump --format '{{.ImageName}}'").strip()

    def diagnose():
        for cmd in [
            "cat /var/lib/weft/outbox/report.json",
            f"cat {UNIT}",
            "systemctl status weft-pump.service --no-pager || true",
            "podman ps -a",
            "podman images",
            "journalctl -u weft-executor -u weft-pump --no-pager | tail -40",
        ]:
            device.log(f"$ {cmd}\n{device.execute(cmd)[1]}")

    device.start()
    device.wait_for_unit("weft-executor.service")
    device.wait_for_unit("weft-decider.service")

    try:
        with subtest("version 1 runs sandboxed"):
            wait_installed(V1)
            device.succeed("systemctl is-active weft-pump.service")
            assert running_image().endswith(":" + V1[:12]), running_image()
            ro, net = device.succeed(
                "podman inspect weft-pump --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.NetworkMode}}'"
            ).split()
            assert (ro, net) == ("true", "none"), (ro, net)
            device.fail("podman exec weft-pump touch /x")
            caps = device.succeed("podman exec weft-pump grep CapEff /proc/self/status")
            assert caps.split()[1] == "0000000000000000", caps
            device.fail("podman exec weft-pump sh -c 'ip link | grep -v lo: | grep -q state'")
            cfg = json.loads(device.succeed("podman exec weft-pump cat /config/config.json"))
            assert cfg == {"greeting": "hello"}, cfg
            device.fail("podman exec weft-pump touch /config/x")

        with subtest("version 2: grants open a shared volume, and the app survives a reboot"):
            insert_stick(2)
            wait_installed(V2)
            mount = device.succeed("podman volume inspect weft-vol-data --format '{{.Mountpoint}}'").strip()
            device.wait_until_succeeds(f"grep -qx v2 {mount}/hello", timeout=30)
            device.wait_until_succeeds(
                "podman exec weft-pump cat /config/config.json | jq -e '.greeting == \"hi\"'", timeout=60
            )
            device.shutdown()
            device.start()
            device.wait_for_unit("weft-pump.service")
            assert running_image().endswith(":" + V2[:12]), running_image()

        with subtest("version 3 crashes: rolled back to version 2, held"):
            insert_stick(3)
            wait_failed("failed its health check")
            assert installed() == V2, report()
            device.succeed("systemctl is-active weft-pump.service")
            assert running_image().endswith(":" + V2[:12]), running_image()
            device.wait_until_succeeds(
                "jq -e '[.held[] | select(.install == \"app/pump\")] | length == 1' /var/lib/weft/outbox/report.json",
                timeout=30,
            )
            # Held: not tried again, so version 2 is not restarted.
            invocation = device.succeed("systemctl show -p InvocationID --value weft-pump.service")
            time.sleep(10)
            again = device.succeed("systemctl show -p InvocationID --value weft-pump.service")
            assert invocation == again, (invocation, again)

        with subtest("version 4 asks for a grant this executor cannot enforce: nothing starts"):
            insert_stick(4)
            wait_failed("not supported")
            assert installed() == V2, report()
            assert running_image().endswith(":" + V2[:12]), running_image()

        with subtest("absent: app, unit and images are gone"):
            insert_stick(5)
            device.wait_until_succeeds(
                "jq -e '.installed | has(\"app/pump\") | not' /var/lib/weft/outbox/report.json",
                timeout=60,
            )
            device.succeed(f"test ! -e {UNIT}")
            device.fail("podman container exists weft-pump")
            images = device.succeed("podman images --format '{{.Repository}}'")
            assert "localhost/weft/pump" not in images, images
            device.fail("systemctl is-active weft-pump.service")
    except Exception:
        diagnose()
        raise
  '';
}

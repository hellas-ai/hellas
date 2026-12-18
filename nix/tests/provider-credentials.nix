{
  self,
  pkgs,
  package,
}:
let
  # A shared object and a loader that copies it into a directory and dlopens
  # it there, as Catena does with the objects it compiles below TMPDIR.
  execProbe = pkgs.runCommandCC "hellas-exec-probe" { } ''
    mkdir -p $out/bin $out/lib
    $CC -shared -fPIC -o $out/lib/probe.so ${pkgs.writeText "probe.c" ''
      int hellas_probe(void) { return 42; }
    ''}
    $CC -o $out/bin/hellas-exec-probe ${pkgs.writeText "load.c" ''
      #include <dlfcn.h>
      #include <stdio.h>

      int main(int argc, char **argv) {
          if (argc != 3) return 2;
          char path[4096];
          snprintf(path, sizeof path, "%s/hellas-exec-probe.so", argv[2]);
          FILE *in = fopen(argv[1], "rb"), *out = fopen(path, "wb");
          if (!in || !out) { perror(path); return 2; }
          char buffer[65536];
          size_t n;
          while ((n = fread(buffer, 1, sizeof buffer, in)) > 0) fwrite(buffer, 1, n, out);
          fclose(in);
          if (fclose(out)) { perror(path); return 2; }
          void *object = dlopen(path, RTLD_NOW);
          remove(path);
          if (!object) { fprintf(stderr, "%s\n", dlerror()); return 1; }
          int (*probe)(void) = (int (*)(void))dlsym(object, "hellas_probe");
          if (!probe || probe() != 42) { fprintf(stderr, "probe symbol\n"); return 1; }
          puts("dlopen ok");
          return 0;
      }
    ''} -ldl
  '';
in
{
  # The module's provider as deployed on hosts: DynamicUser, with the owner
  # passkey and device identity delivered by LoadCredentialEncrypted and
  # compiler scratch below the state directory. systemd hands the credentials
  # to the service root-owned and mounts the state directory noexec inside the
  # unit, so this boots the real unit and checks that the provider accepts its
  # credentials and keeps running, and that its scratch directory can hold
  # code it maps executable. The provider has no configuration and no network;
  # the check is credentials, scratch and startup, not serving work.
  provider-credentials = pkgs.testers.runNixOSTest {
    name = "provider-credentials";
    nodes.machine =
      { lib, ... }:
      {
        imports = [ self.nixosModules.default ];
        services.hellas = {
          enable = true;
          inherit package;
          passkey = "/var/lib/hellas-secrets/owner.cred";
          identityFile = "/var/lib/hellas-secrets/identity.cred";
          encryptCredentials = true;
          scratchDir = "/var/lib/hellas/scratch";
          # Logs the identity it loaded, after the passkey.
          environment.RUST_LOG = "info";
        };
        # Start it once the test has sealed its credentials.
        systemd.services.hellas.wantedBy = lib.mkForce [ ];
        environment.systemPackages = [
          package
          pkgs.acl
        ];
      };
    testScript = ''
      import time

      machine.wait_for_unit("multi-user.target")

      # The operator's side: make an owner passkey and a device identity, then
      # seal each under the host key (no TPM in the VM) with its credential ID.
      machine.succeed(
          "install -d -m 0700 /root/owner /var/lib/hellas-secrets",
          "hellas --home /root/owner identity init",
          "systemd-creds encrypt --with-key=host --name=owner-passkey "
          "/root/owner/principal.key /var/lib/hellas-secrets/owner.cred",
          "systemd-creds encrypt --with-key=host --name=identity "
          "/root/owner/identity /var/lib/hellas-secrets/identity.cred",
      )
      node_id = machine.succeed("hellas --home /root/owner identity show-node-id").strip()

      # Operator-provisioned scratch below the state directory; systemd hands
      # the whole state directory to the dynamic user when the unit starts.
      machine.succeed("install -d -m 0700 /var/lib/private /var/lib/private/hellas/scratch")

      machine.succeed("systemctl start hellas.service")
      # Diagnostics only: the directory goes away when the unit stops.
      credentials = "/run/credentials/hellas.service"
      print(machine.execute(
          f"stat -c '%U:%G %a %n' {credentials} {credentials}/owner-passkey {credentials}/identity; "
          f"getfacl -n {credentials}/owner-passkey"
      )[1])

      # The identity is loaded after the owner passkey, so its log line means
      # both credentials were accepted. Stop at either outcome.
      journal = ""
      for _ in range(60):
          journal = machine.succeed("journalctl -u hellas.service -o cat")
          if "loaded provider identity" in journal or "must be a private file" in journal:
              break
          time.sleep(1)
      assert "must be a private file" not in journal, journal
      assert f"loaded provider identity node_id={node_id}" in journal, journal

      time.sleep(10)
      state = machine.succeed("systemctl show -p ActiveState -p NRestarts hellas.service")
      assert "ActiveState=active" in state and "NRestarts=0" in state, state
      journal = machine.succeed("journalctl -u hellas.service -o cat")
      assert "must be a private file" not in journal, journal

      # Inside the unit's mount namespace the scratch directory must allow
      # exec while the rest of the state directory stays noexec.
      pid = machine.succeed("systemctl show -p MainPID --value hellas.service").strip()
      environ = machine.succeed(f"tr '\\0' '\\n' < /proc/{pid}/environ")
      assert "TMPDIR=/var/lib/hellas/scratch" in environ.splitlines(), environ
      mountinfo = machine.succeed(f"cat /proc/{pid}/mountinfo")
      print(machine.succeed(f"grep -E 'hellas|private' /proc/{pid}/mountinfo"))

      def mount_options(path):
          # DynamicUser state lives under /var/lib/private behind a symlink.
          path = machine.succeed(f"readlink -m {path}").strip()
          found = None
          for line in mountinfo.splitlines():
              fields = line.split()
              point = fields[4]
              if path == point or path.startswith(point.rstrip("/") + "/"):
                  if found is None or len(point) >= len(found[0]):
                      found = (point, fields[5].split(","))
          return found

      for path in ["/var/lib/hellas/scratch", "/var/lib/hellas", "/var/cache/hellas", "/run/hellas"]:
          print(path, mount_options(path))

      # Load code from scratch as the unit's user in the unit's namespace.
      uid, gid = machine.succeed(f"stat -c '%u %g' /proc/{pid}").split()
      status, loaded = machine.execute(
          f"nsenter -t {pid} -m -S {uid} -G {gid} -- "
          "${execProbe}/bin/hellas-exec-probe ${execProbe}/lib/probe.so /var/lib/hellas/scratch 2>&1"
      )
      print(loaded)

      scratch = mount_options("/var/lib/hellas/scratch")
      assert "noexec" not in scratch[1], scratch
      for kept in ["/var/lib/hellas/.hellas", "/var/cache/hellas"]:
          state = mount_options(kept)
          assert "noexec" in state[1], (kept, state)
      assert status == 0 and "dlopen ok" in loaded, loaded
    '';
  };
}

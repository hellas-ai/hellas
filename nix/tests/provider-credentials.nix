{
  self,
  pkgs,
  package,
}:
{
  # The module's provider as deployed on hosts: DynamicUser, with the owner
  # passkey and device identity delivered by LoadCredentialEncrypted. systemd
  # hands those to the service root-owned, so this boots the real unit and
  # checks the provider accepts them and keeps running. The provider has no
  # configuration and no network; the check is credential loading and startup,
  # not serving work.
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
    '';
  };
}

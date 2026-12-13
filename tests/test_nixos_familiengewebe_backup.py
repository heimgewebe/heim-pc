"""Exercise the native backup orchestration with disposable data only."""
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "nixos/system/modules/familiengewebe-restic-backup.sh"
MODULE = SCRIPT.with_name("restic-seagate-backup.nix")
REVISION = "a" * 40
INVOCATION = "b" * 32
REAL_RESTIC = shutil.which("restic")


class FamiliengewebeBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="family-backup-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.repo = self.root / "repository"
        self.repo.mkdir()
        self.log = self.root / "log.jsonl"
        self.mode = self.root / "mode"
        self.mode.write_text("ok")
        self.counter = self.root / "counter"
        self.counter.write_text("0")
        self.env = {
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "RESTIC_REPOSITORY": str(self.repo),
            "INVOCATION_ID": INVOCATION,
            "HOME": str(self.root),
        }
        self.write_executable("runuser", f"""
import json, os, pathlib, sys
root = pathlib.Path({str(self.root)!r})
mode = (root / "mode").read_text()
assert "RESTIC_REPOSITORY" not in os.environ
assert "RESTIC_PASSWORD_FILE" not in os.environ
assert "RESTIC_PASSWORD" not in os.environ
args = sys.argv[1:]
assert args[:4] == ["-u", "alex", "--", "ssh"]
assert "StrictHostKeyChecking=yes" in args
assert "BatchMode=yes" in args
assert "UpdateHostKeys=no" in args
assert args[-2] == "commonserver"
with (root / "log.jsonl").open("a") as log:
    log.write(json.dumps({{"source": args[-1]}}) + "\\n")
if "rev-parse HEAD" in args[-1]:
    n = int((root / "counter").read_text()) + 1
    (root / "counter").write_text(str(n))
    print("invalid" if mode == "invalid" else "c" * 40 if mode == "drift" and n > 1 else {REVISION!r})
elif "pg_dump" in args[-1]:
    sys.stdout.buffer.write(b"synthetic-database")
    sys.exit(7 if mode == "db-fail" else 0)
elif "tar -C /" in args[-1]:
    sys.stdout.buffer.write(b"synthetic-configuration")
    sys.exit(8 if mode == "config-fail" else 0)
else:
    sys.exit(9)
""")
        self.write_executable("restic", f"""
import json, pathlib, subprocess, sys
root = pathlib.Path({str(self.root)!r})
args = sys.argv[1:]
assert args[0] == "backup"
assert "--stdin-from-command" in args
split = args.index("--")
result = subprocess.run(args[split+1:], capture_output=True)
if result.returncode:
    sys.exit(result.returncode)
with (root / "log.jsonl").open("a") as log:
    log.write(json.dumps({{"snapshot": args[:split], "fixture": result.stdout.decode()}}) + "\\n")
""")

    def write_executable(self, name, source):
        path = self.bin / name
        path.write_text("#!" + sys.executable + "\n" + source)
        path.chmod(0o700)

    def invoke(self, mode="ok", *, configured=True):
        self.mode.write_text(mode)
        if configured:
            (self.repo / "config").touch()
        return subprocess.run(
            ["bash", str(SCRIPT)], env=self.env, cwd=self.root,
            capture_output=True, text=True, timeout=30,
        )

    def snapshots(self):
        if not self.log.exists():
            return []
        return [entry for entry in map(json.loads, self.log.read_text().splitlines()) if "snapshot" in entry]

    def test_pair_uses_existing_source_identity_and_native_invocation(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("backup pair completed", result.stdout)
        snapshots = self.snapshots()
        self.assertEqual(len(snapshots), 2)
        for snapshot, filename, category, fixture in zip(
            snapshots,
            ("familiengewebe.dump", "familiengewebe-recovery.tar"),
            ("familiengewebe-postgres", "familiengewebe-recovery-config"),
            ("synthetic-database", "synthetic-configuration"),
        ):
            args = snapshot["snapshot"]
            self.assertEqual(args[args.index("--stdin-filename") + 1], filename)
            self.assertIn(category, args)
            self.assertIn("revision:" + REVISION, args)
            self.assertIn("invocation:" + INVOCATION, args)
            self.assertEqual(snapshot["fixture"], fixture)
        self.assertEqual(set(p.name for p in self.root.iterdir()),
                         {"bin", "repository", "mode", "counter", "log.jsonl"})

    def test_briefing_restore_inputs_and_archive_pressure(self):
        self.write_executable("df", 'print("Use%\\n 91%")')
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("91% full", result.stderr)
        commands = [json.loads(line).get("source", "") for line in self.log.read_text().splitlines()]
        tar, = [line for line in commands if "tar -C /" in line]
        self.assertEqual(shlex.split(tar)[:9], [
            "sudo", "-n", "flock", "-s", "-w", "60",
            "/run/lock/familiengewebe-deploy.lock", "bash", "-ec",
        ])
        self.assertIn("etc/familiengewebe/briefing-member", tar)
        self.assertIn("etc/familiengewebe/briefing-ntfy-topic", tar)
        self.assertEqual(len(self.snapshots()), 2)

    def test_ntfy_recovery_archive_is_complete_or_fails_closed(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = [json.loads(line).get("source", "") for line in self.log.read_text().splitlines()]
        command, = [line for line in commands if "tar -C /" in line]
        script = shlex.split(command)[-1]
        fixture = self.root / "source"
        fixture.mkdir()
        # Run the actual remote path-selection program against an isolated
        # fixture owned by this test user, never the real root filesystem.
        script = script.replace("cd /\n", 'cd "$FIXTURE"\n').replace(
            "tar -C / -cf -", 'tar -C "$FIXTURE" -cf -')
        baseline = {
            "etc/familiengewebe/runtime.env", "etc/familiengewebe/briefing-member",
            "etc/familiengewebe/briefing-ntfy-topic",
            "etc/systemd/system/familiengewebe-tailnet.service",
            "var/lib/familiengewebe-tailnet", "var/lib/private/familiengewebe-tailnet",
        }
        optional = {
            "etc/familiengewebe/changes-recipients.json": 0o600,
            "etc/ntfy/server.yml": 0o640,
            "etc/apt/sources.list.d/ntfy.list": 0o644,
            "etc/apt/keyrings/ntfy.gpg": 0o644,
        }
        def put(name, mode):
            path = fixture / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"synthetic recovery input")
            path.chmod(mode)
        for name in baseline:
            put(name, 0o600)
        def archive():
            return subprocess.run(["bash", "-ec", script],
                                  env={**os.environ, "FIXTURE": str(fixture)},
                                  capture_output=True, timeout=20)
        def names(result):
            self.assertEqual(result.returncode, 0, result.stderr)
            with tarfile.open(fileobj=io.BytesIO(result.stdout)) as stream:
                return {member.name: member.mode for member in stream.getmembers()}
        self.assertEqual(set(names(archive())), baseline)
        for name, mode in optional.items():
            put(name, mode)
        complete = names(archive())
        self.assertEqual(set(complete), baseline | set(optional))
        for name, mode in optional.items():
            self.assertEqual(complete[name], mode)
        config = fixture / "etc/ntfy/server.yml"
        config.unlink()
        self.assertNotEqual(archive().returncode, 0)
        put("etc/ntfy/server.yml", 0o644)
        self.assertNotEqual(archive().returncode, 0)
        config.unlink()
        config.symlink_to(fixture / "etc/familiengewebe/runtime.env")
        self.assertNotEqual(archive().returncode, 0)

    def test_missing_repository_does_not_contact_source(self):
        self.assertNotEqual(self.invoke(configured=False).returncode, 0)
        self.assertFalse(self.log.exists())

    def test_invalid_revision_stops_before_backup(self):
        self.assertNotEqual(self.invoke("invalid").returncode, 0)
        self.assertEqual(self.snapshots(), [])

    def test_failed_dump_does_not_publish_or_start_config(self):
        result = self.invoke("db-fail")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("backup pair completed", result.stdout)
        self.assertEqual(self.snapshots(), [])
        self.assertNotIn("tar -C /", self.log.read_text())

    def test_release_drift_prevents_complete_pair(self):
        result = self.invoke("drift")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("backup pair completed", result.stdout)
        self.assertEqual(len(self.snapshots()), 1)
        self.assertNotIn("tar -C /", self.log.read_text())

    def test_failed_config_keeps_db_snapshot_but_no_pair_success(self):
        result = self.invoke("config-fail")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("backup pair completed", result.stdout)
        self.assertEqual(len(self.snapshots()), 1)

    @unittest.skipUnless(REAL_RESTIC, "real restic executable unavailable")
    def test_real_encrypted_repository_roundtrip_and_failed_source(self):
        # A fresh local repository, a synthetic ephemeral passphrase, no fleet
        # transport and no production credentials or data.
        (self.bin / "restic").unlink()
        self.env["RESTIC_PASSWORD"] = os.urandom(24).hex()
        self.env["RESTIC_CACHE_DIR"] = str(self.root / "cache")
        def restic(*args):
            return subprocess.check_output(
                [REAL_RESTIC, *args], env=self.env, cwd=self.root, timeout=60,
            )
        restic("init")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        snapshots = json.loads(restic("snapshots", "--json"))
        self.assertEqual(len(snapshots), 2)
        for category, name, fixture in (
            ("familiengewebe-postgres", "/familiengewebe.dump", b"synthetic-database"),
            ("familiengewebe-recovery-config", "/familiengewebe-recovery.tar", b"synthetic-configuration"),
        ):
            snapshot = next(s for s in snapshots if category in s["tags"])
            self.assertIn("invocation:" + INVOCATION, snapshot["tags"])
            self.assertEqual(restic("dump", snapshot["id"], name), fixture)
        result = self.invoke("db-fail")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(json.loads(restic("snapshots", "--json"))), 2)

    def test_nix_binding_reuses_schedule_and_isolates_activation(self):
        module = MODULE.read_text()
        local = module.split('systemd.services."restic-backups-heim-pc" = {', 1)[1].split(
            'systemd.services."heim-pc-familiengewebe-backup" = {', 1)[0]
        self.assertNotIn("heim-pc-familiengewebe-backup", local)
        family = module.split('systemd.services."heim-pc-familiengewebe-backup" = {', 1)[1].split(
            'systemd.timers."heim-pc-familiengewebe-backup" = {', 1)[0]
        self.assertNotIn("restic-backups-heim-pc.service", family)
        self.assertIn('wants = [ "network-online.target" ];', family)
        self.assertIn('after = [ "network-online.target" "tailscaled.service" ];', family)
        timer = module.split('systemd.timers."heim-pc-familiengewebe-backup" = {', 1)[1].split(
            'systemd.services."heim-pc-restic-retention" = {', 1)[0]
        self.assertIn('wantedBy = [ "timers.target" ];', timer)
        self.assertIn("timerConfig = localBackup.timerConfig;", timer)
        self.assertIn("RESTIC_REPOSITORY = localBackup.repository;", family)
        self.assertIn("RESTIC_PASSWORD_FILE = localBackup.passwordFile;", family)
        self.assertIn('RequiresMountsFor = [ "/var/lib/heim-pc-backup" "/persist" ];', family)
        self.assertNotIn("restic unlock", SCRIPT.read_text())

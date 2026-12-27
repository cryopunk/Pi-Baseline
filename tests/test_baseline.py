import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "pi-baseline"
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader("baseline", str(CLI))
spec = importlib.util.spec_from_loader(loader.name, loader)
pb = importlib.util.module_from_spec(spec)
loader.exec_module(pb)


class FixtureChecks(unittest.TestCase):
    def test_os(self):
        f = pb.os_check('ID=debian\nVERSION_CODENAME="bookworm"\nVERSION_ID="12"\n', "Raspberry Pi 4", "aarch64")
        self.assertEqual(f["state"], "info")
        self.assertTrue(f["facts"]["raspberry_pi_detected"])
        self.assertEqual(pb.os_check("ID=unknown\n")["state"], "unknown")
        self.assertEqual(pb.os_check("ID=debian\nVERSION_CODENAME=buster\n")["state"], "attention")

    def test_update_fresh_and_stale(self):
        data = "Listing... Done\nexample/stable 2 arm64 [upgradable from: 1]\n"
        self.assertEqual(pb.updates_check(data, 2, "periodic_stamp")["state"], "attention")
        self.assertEqual(pb.updates_check(data, 9, "periodic_stamp")["state"], "unknown")
        self.assertEqual(pb.updates_check("garbled", 1, "periodic_stamp")["state"], "unknown")
        self.assertEqual(pb.updates_check("Listing...\n", None, "unavailable")["state"], "unknown")
        self.assertEqual(pb.updates_check("Listing...\n", 3, "periodic_stamp")["state"], "info")

    def test_metadata_age(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            stamp = d / "stamp"
            lists = d / "lists"
            lists.mkdir()
            now = 1700000000
            for days, name in [(3, "test_InRelease"), (10, "other_Release")]:
                p = lists / name
                p.touch()
                os.utime(p, (now-days*86400, now-days*86400))
            self.assertEqual(pb.metadata_age(now, stamp, lists), (10, "oldest_release_mtime"))
            stamp.touch()
            os.utime(stamp, (now-2*86400, now-2*86400))
            self.assertEqual(pb.metadata_age(now, stamp, lists), (2, "periodic_stamp"))

    def test_listener_redaction(self):
        sockets = """tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*
udp UNCONN 0 0 [::]:5353 [::]:*
tcp LISTEN 0 32 192.0.2.15:443 0.0.0.0:*
tcp LISTEN 0 8 [::1]:9000 [::]:*
"""
        f = pb.services_check(sockets)
        self.assertEqual(f["state"], "attention")
        self.assertEqual(f["facts"]["non_loopback_bindings"], 3)
        self.assertNotIn("192.0.2.15", json.dumps(f))
        self.assertEqual(pb.services_check(None)["state"], "unknown")
        self.assertEqual(pb.services_check("malformed")["state"], "unknown")
        self.assertEqual(pb.services_check("")["state"], "info")

    def test_ssh_defaults(self):
        safe = ("permitrootlogin no\npasswordauthentication no\n"
                "kbdinteractiveauthentication no\npermitemptypasswords no\npubkeyauthentication yes\n")
        self.assertEqual(pb.ssh_check(safe)["state"], "info")
        f = pb.ssh_check(safe.replace("permitrootlogin no", "permitrootlogin yes"))
        self.assertEqual((f["state"], f["severity"]), ("attention", "high"))
        self.assertEqual(pb.ssh_check("passwordauthentication no")["state"], "unknown")
        self.assertEqual(pb.ssh_check(safe + "allowusers sample_private_name\n")["facts"], pb.ssh_check(safe)["facts"])

    def test_firewall(self):
        base = {"nftables": [
            {"metainfo": {"json_schema_version": 1}},
            {"chain": {"name": "sensitive", "family": "inet", "hook": "input", "policy": "drop"}},
            {"rule": {"comment": "secret-test-marker"}}]}
        result = pb.firewall_check(json.dumps(base))
        self.assertEqual(result["state"], "info")
        self.assertNotIn("sensitive", json.dumps(result))
        self.assertNotIn("secret-test-marker", json.dumps(result))
        self.assertEqual(pb.firewall_check('{"nftables": []}')["state"], "attention")
        self.assertEqual(pb.firewall_check("not JSON")["state"], "unknown")
        base["nftables"][1]["chain"]["family"] = "ip"
        self.assertEqual(pb.firewall_check(json.dumps(base))["state"], "attention")

    def test_accounts_no_names(self):
        passwd = "root:x:0:0::/root:/bin/bash\nexample_user:x:1000:1000::/home/example:/bin/bash\nuidzero:x:0:0::/x:/bin/false\n"
        group = "sudo:x:27:example_user\nwheel:x:28:example_user\n"
        result = pb.accounts_check(passwd, group)
        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["facts"]["sudo_or_wheel_members"], 1)
        self.assertNotIn("example_user", json.dumps(result))
        self.assertEqual(pb.accounts_check(None, group)["state"], "unknown")

    def test_drift(self):
        before = {key: {"state": "info", "severity": "info", "facts": {}} for key in pb.CHECK_IDS}
        after = json.loads(json.dumps(before))
        before["updates"]["facts"]["metadata_age_days"] = 1
        after["updates"]["facts"]["metadata_age_days"] = 2
        self.assertEqual(pb.diff_reports(before, after)["changes"], [])
        after["updates"]["facts"]["cached_upgrade_candidates"] = 2
        changes = pb.diff_reports(before, after)["changes"]
        self.assertEqual(changes[0]["changed_fields"], ["cached_upgrade_candidates"])
        self.assertEqual(len(changes), 1)

    def test_snapshot_cannot_overwrite_or_follow_existing_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "snapshot.json"
            pb.write_snapshot(p, {"schema_version": 1})
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                pb.write_snapshot(p, {})
            symlink = Path(tmp) / "symlink"
            symlink.symlink_to(p)
            with self.assertRaises(FileExistsError):
                pb.write_snapshot(symlink, {})


class EntryPointTests(unittest.TestCase):
    def test_help(self):
        reply = subprocess.run([str(CLI), "--help"], capture_output=True, text=True, check=True)
        self.assertIn("audit", reply.stdout)

    def test_actual_audit_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "snapshot.json"
            reply = subprocess.run([str(CLI), "audit", "--json", "--save", str(p)],
                                   capture_output=True, text=True, check=True, timeout=100)
            report = json.loads(reply.stdout)
            self.assertEqual(report, json.loads(p.read_text()))
            self.assertEqual({f["id"] for f in report["findings"]}, pb.CHECK_IDS)
            self.assertTrue(all(f["state"] in pb.STATES for f in report["findings"]))
            # Compare exactly one saved observation rather than assuming host stability.
            reply = subprocess.run([str(CLI), "diff", str(p), str(p), "--json", "--fail-on-change"],
                                   capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(reply.stdout)["changes"], [])
            malformed = Path(tmp) / "malformed.json"
            malformed.write_text("{}")
            reply = subprocess.run([str(CLI), "diff", str(p), str(malformed)], capture_output=True, text=True)
            self.assertEqual(reply.returncode, 2)


if __name__ == "__main__":
    unittest.main()

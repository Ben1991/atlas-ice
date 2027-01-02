"""`atlas-ice token new` and `token revoke`, run on a throwaway secrets file."""

import hashlib
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = (ROOT / "scripts" / "atlas-ice.sh").read_text()


class ReadTokenTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = pathlib.Path(self.tmp.name)
        self.secrets, self.calls, self.script = d / "secrets.env", d / "calls", d / "cli.sh"
        self.secrets.write_text("DASH_PASS=keep-me\nREPORT_TOKEN=keep-me-too\n")
        self.secrets.chmod(0o600)
        self.calls.write_text("")
        text = CLI.replace("/etc/atlas-ice/secrets.env", str(self.secrets))
        text = text.replace("need_root() {", f'systemctl() {{ echo "$@" >> "{self.calls}"; }}\nneed_root() {{ return 0;', 1)
        self.script.write_text(text)

    def run_cli(self, *args):
        return subprocess.run(["bash", str(self.script), *args], capture_output=True, text=True)

    def saved(self):
        return re.findall(r"^READ_TOKEN_SHA256=(.*)$", self.secrets.read_text(), re.M)

    def test_new_rotate_revoke(self):
        old = self.run_cli("token", "new").stdout.strip()
        self.assertRegex(old, r"^[0-9a-f]{64}$")
        self.assertEqual(self.saved(), [hashlib.sha256(old.encode()).hexdigest()])
        self.assertNotIn(old, self.secrets.read_text())
        new = self.run_cli("token", "new").stdout.strip()
        self.assertNotEqual(new, old)
        self.assertEqual(self.saved(), [hashlib.sha256(new.encode()).hexdigest()])
        self.assertEqual(self.run_cli("token", "revoke").returncode, 0)
        self.assertEqual(self.saved(), [""])
        text = self.secrets.read_text()
        self.assertIn("DASH_PASS=keep-me\n", text)
        self.assertIn("REPORT_TOKEN=keep-me-too\n", text)
        self.assertEqual(stat.S_IMODE(os.stat(self.secrets).st_mode), 0o600)
        self.assertEqual(self.calls.read_text().count("restart atlas-ice-brain"), 3)

    def test_anything_else_changes_nothing(self):
        before = self.secrets.read_text()
        for args in (["token"], ["token", "show"]):
            r = self.run_cli(*args)
            self.assertEqual(r.returncode, 1)
            self.assertIn("Usage", r.stdout)
        self.assertEqual(self.secrets.read_text(), before)
        self.assertEqual(self.calls.read_text(), "")

    def test_the_installer_keeps_it(self):
        text = (ROOT / "install.sh").read_text()
        self.assertIn('READ_TOKEN_SHA256="$(getv READ_TOKEN_SHA256 "$SECRETS")"', text)
        self.assertIn("\nREAD_TOKEN_SHA256=$READ_TOKEN_SHA256\n", text)


if __name__ == "__main__":
    unittest.main()

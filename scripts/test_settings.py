"""Tests for settings.py, the root helper that applies dashboard settings.
Run: python3 -m unittest scripts/test_settings.py"""

import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import settings  # noqa: E402

AWS_ID = "AKIA" + "Q" * 16
AWS_SECRET = "a" * 20 + "/" + "b" * 19


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.etc = os.path.join(self.tmp.name, "etc")
        self.data = os.path.join(self.tmp.name, "data")
        os.makedirs(self.etc)
        os.makedirs(self.data)
        self.conf = os.path.join(self.etc, "atlas-ice.env")
        self.secrets = os.path.join(self.etc, "secrets.env")
        with open(self.conf, "w") as f:
            f.write("SHELL_PORT=22\nAI_VALIDATE=true\nAI_PROVIDER=deepseek\nAI_MODEL=deepseek-chat\nBAN_AFTER_CMDS=6\nALLOWLIST=5.88.239.201\n")
        with open(self.secrets, "w") as f:
            f.write("DASH_PASS=keepme\nOPEN_AI_SECRET_KEY=sk-old-key-123456\nBAIT_AI_KEY=sk-proj-" + "x" * 30 + "\n")
        os.chmod(self.secrets, 0o600)
        self.ran = []
        self.paths = settings.Paths(etc=self.etc, data=self.data, log=os.path.join(self.tmp.name, "apply.log"),
                                    install=[sys.executable, "-c", "print('installer ran')"])

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, obj):
        p = os.path.join(self.data, settings.REQUEST)
        with open(p, "w") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    def status(self):
        with open(os.path.join(self.data, settings.STATUS)) as f:
            return json.load(f)

    def env(self, path):
        with open(path) as f:
            return dict(l.rstrip("\n").split("=", 1) for l in f if "=" in l)

    def test_siem_export_takes_only_its_three_values(self):
        for v in ("off", "sentinel", "ecs"):
            self.assertEqual(settings.check("SIEM_EXPORT", v), v)
        for v in ("", "splunk", "ecs\nDASH_PASS=x"):
            with self.assertRaises(ValueError):
                settings.check("SIEM_EXPORT", v)

    def test_public_url_is_a_plain_web_address(self):
        for v in ("", "https://ice.example.com", "https://ice.example.com/", "http://203.0.113.7:8090/atlas-ice/"):
            self.assertEqual(settings.check("PUBLIC_URL", v), v)
        for v in ("ice.example.com", "ftp://ice.example.com", "https://user:pw@ice.example.com", "https://ice.example.com/?a=b",
                  "https://ice.example.com/#x", "https://ice.example.com/$(id)", "https://ice.example.com\nDASH_PASS=x", "https://"):
            with self.assertRaises(ValueError, msg=v):
                settings.check("PUBLIC_URL", v)

    def test_the_defaults_are_accepted(self):
        for k, v in settings.DEFAULTS.items():
            self.assertEqual(settings.check(k, v), v, k)

    def test_numbers_up_to_their_limit(self):
        for v in ("1024", "131072", "1048576"):
            self.assertEqual(settings.check("OUT_MAX", v), v)
        self.assertEqual(settings.check("OUT_MAX", "009000"), "9000")
        self.assertEqual(settings.check("SHELL_ADMIT_AFTER", "0"), "0")  # never let anyone in
        for k, v in (("OUT_MAX", "1048577"), ("OUT_MAX", "1023"), ("OUT_MAX", "9" * 5000), ("OUT_MAX", "-1"),
                     ("OUT_MAX", "1e5"), ("OUT_MAX", "\u0661\u0660\u0662\u0664"), ("SHELL_ADMIT_AFTER", "21")):
            with self.assertRaises(ValueError, msg=f"{k} {v[:9]}"):
                settings.check(k, v)

    def test_never_ban_list_with_spaces(self):
        for v in ("198.51.100.7, home.example.net", " 198.51.100.7 ,home.example.net, ", "198.51.100.7 home.example.net"):
            self.assertEqual(settings.check("ALLOWLIST", v), "198.51.100.7,home.example.net")
        self.assertEqual(settings.check("ALLOWLIST", " "), "")
        for v in ("198.51.100.7\nDASH_PASS=x", "a;b", "$(id)"):
            with self.assertRaises(ValueError):
                settings.check("ALLOWLIST", v)

    def test_apply_updates_files_and_reports_ok(self):
        self.request({"BAN_AFTER_CMDS": "8", "PUBLIC_PAGE": True, "OPEN_AI_SECRET_KEY": "sk-new-key-987654",
                      "BAIT_AWS_KEY_ID": AWS_ID, "BAIT_AWS_SECRET": AWS_SECRET})
        settings.apply(self.paths)
        conf, sec = self.env(self.conf), self.env(self.secrets)
        self.assertEqual(conf["BAN_AFTER_CMDS"], "8")
        self.assertEqual(conf["PUBLIC_PAGE"], "true")
        self.assertEqual(conf["SHELL_PORT"], "22", "other settings are kept")
        self.assertEqual(sec["OPEN_AI_SECRET_KEY"], "sk-new-key-987654")
        self.assertEqual(sec["DASH_PASS"], "keepme")
        self.assertEqual(sec["BAIT_AWS_KEY_ID"], AWS_ID)
        self.assertEqual(stat.S_IMODE(os.stat(self.secrets).st_mode), 0o600, "secrets keep their mode")
        st = self.status()
        self.assertEqual(st["state"], "idle")
        self.assertEqual(st["result"], "ok")
        self.assertEqual(st["values"]["BAN_AFTER_CMDS"], "8")
        self.assertTrue(st["secrets"]["OPEN_AI_SECRET_KEY"])
        self.assertNotIn("sk-new-key-987654", json.dumps(st), "the status never carries a secret")
        self.assertFalse(os.path.exists(os.path.join(self.data, settings.REQUEST)), "the request is consumed")

    def test_invalid_value_changes_nothing(self):
        with open(self.conf) as f:
            before = f.read()
        self.request({"BAN_AFTER_CMDS": "8", "AI_MODEL": "x|rm -rf /"})
        settings.apply(self.paths)
        with open(self.conf) as f:
            self.assertEqual(f.read(), before)
        st = self.status()
        self.assertEqual(st["result"], "error")
        self.assertIn("AI_MODEL", st["message"])
        self.assertNotIn("rm -rf", st["message"], "rejected values are not echoed")

    def test_unknown_key_and_newlines_are_rejected(self):
        for req in ({"DASH_PASS": "new"}, {"ALLOWLIST": "1.2.3.4\nDASH_PASS=x"}, "[1,2]", "not json"):
            self.request(req)
            settings.apply(self.paths)
            self.assertEqual(self.status()["result"], "error", req)
        self.assertEqual(self.env(self.secrets)["DASH_PASS"], "keepme")

    def test_galah_is_a_switch_with_a_daily_cap(self):
        self.request({"GALAH": "/usr/local/bin/galah"})
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "error")
        self.request({"GALAH": "true", "GALAH_DAILY": "300", "GALAH_IP_DAILY": "10"})
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "ok")
        conf = self.env(self.conf)
        self.assertEqual((conf["GALAH"], conf["GALAH_DAILY"], conf["GALAH_IP_DAILY"]), ("true", "300", "10"))
        self.request({"GALAH_DAILY": "0"})
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "error")

    def test_gopot_is_a_switch(self):
        self.request({"GOPOT": "/usr/local/bin/go-pot"})
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "error")
        self.request({"GOPOT": "false"})
        settings.apply(self.paths)
        self.assertEqual(self.env(self.conf)["GOPOT"], "false")

    def test_aws_bait_needs_both_halves(self):
        self.request({"BAIT_AWS_KEY_ID": AWS_ID})
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "error")
        self.assertNotIn("BAIT_AWS_KEY_ID", self.env(self.secrets))

    def test_remove_a_secret(self):
        self.request({"OPEN_AI_SECRET_KEY": ""})
        settings.apply(self.paths)
        self.assertEqual(self.env(self.secrets)["OPEN_AI_SECRET_KEY"], "")
        self.assertFalse(self.status()["secrets"]["OPEN_AI_SECRET_KEY"])

    def test_new_provider_drops_the_old_model(self):
        self.request({"AI_PROVIDER": "openai"})
        settings.apply(self.paths)
        conf = self.env(self.conf)
        self.assertEqual(conf["AI_PROVIDER"], "openai")
        self.assertEqual(conf["AI_MODEL"], "", "the installer then picks the provider's default model")
        self.assertEqual(conf["AI_VALIDATE"], "")

    def test_claude_needs_its_own_key(self):
        self.request({"AI_PROVIDER": "claude"})  # the saved key is DeepSeek's
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "error")
        self.assertIn("another AI provider", self.status()["message"])
        self.assertEqual(self.env(self.conf)["AI_PROVIDER"], "deepseek")
        self.request({"AI_PROVIDER": "claude", "OPEN_AI_SECRET_KEY": "sk-ant-api03-test"})
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "ok")
        self.assertEqual(self.env(self.conf)["AI_PROVIDER"], "claude")
        self.request({"AI_PROVIDER": "openai"})  # and Claude's does not go to OpenAI
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "error")
        self.request({"BAN_AFTER_CMDS": "9"})  # other settings are not held up by it
        settings.apply(self.paths)
        self.assertEqual(self.status()["result"], "ok")

    def test_installer_does_not_end_applying_early(self):
        # the installer writes the status near its end; while it runs for the dashboard that must not say "idle"
        probe = os.path.join(self.tmp.name, "seen")
        self.paths.install = [sys.executable, "-c", (
            "import os, json, subprocess, sys;"
            f"subprocess.run([sys.executable, {settings.__file__!r}, 'status'], env={{**os.environ, 'ATLAS_DATA': {self.data!r}, 'ATLAS_ETC': {self.etc!r}}});"
            f"open({probe!r}, 'w').write(json.load(open(os.path.join({self.data!r}, 'settings.json')))['state'])")]
        self.request({"BAN_AFTER_CMDS": "7"})
        settings.apply(self.paths)
        with open(probe) as f:
            self.assertEqual(f.read(), "applying")
        self.assertEqual(self.status()["state"], "idle")

    def test_installer_failure_is_reported(self):
        self.paths.install = [sys.executable, "-c", "import sys; sys.exit(3)"]
        self.request({"BAN_AFTER_CMDS": "7"})
        settings.apply(self.paths)
        st = self.status()
        self.assertEqual(st["result"], "error")
        self.assertIn("exit 3", st["message"])

    def test_symlinked_request_is_not_followed(self):
        target = os.path.join(self.tmp.name, "elsewhere.json")
        with open(target, "w") as f:
            json.dump({"BAN_AFTER_CMDS": "9"}, f)
        os.symlink(target, os.path.join(self.data, settings.REQUEST))
        settings.apply(self.paths)
        self.assertEqual(self.env(self.conf)["BAN_AFTER_CMDS"], "6")
        self.assertEqual(self.status()["result"], "error")

    def test_symlinked_status_is_replaced_not_written_through(self):
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as f:
            f.write("untouched")
        os.symlink(victim, os.path.join(self.data, settings.STATUS))
        settings.write_status(self.paths)
        with open(victim) as f:
            self.assertEqual(f.read(), "untouched")
        self.assertFalse(os.path.islink(os.path.join(self.data, settings.STATUS)))


if __name__ == "__main__":
    unittest.main()

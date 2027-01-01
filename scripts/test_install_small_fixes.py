"""Regression tests for installer help, none-clearing, and lure preservation (#182)."""

import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = ROOT / "install.sh"
UNINSTALL = ROOT / "uninstall.sh"
CLI = ROOT / "scripts" / "atlas-ice.sh"
UPDATE = ROOT / "scripts" / "update.sh"


class InstallerSmallFixesTest(unittest.TestCase):
    def test_help_prints_all_env_var_lines(self):
        res = subprocess.run(["bash", str(INSTALL), "--help"], capture_output=True, text=True, check=True)
        for token in ("HUMAN_BAN", "ABUSEIPDB_KEY", "AI_PROVIDER", "OLLAMA_INSTALL"):
            self.assertIn(token, res.stdout)

    def test_clear_none_helper_clears_existing_value(self):
        src = INSTALL.read_text()
        self.assertIn("clear_none()", src)
        script = f"""
{src[src.index('clear_none()'):src.index('ask_secret()')]}
VAL=old.example.com; clear_none VAL; echo "keep=$VAL"
VAL=none; clear_none VAL; echo "lower=$VAL"
VAL=NONE; clear_none VAL; echo "upper=$VAL"
"""
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.splitlines(), ["keep=old.example.com", "lower=", "upper="])

    def test_shell_scripts_have_valid_syntax(self):
        for path in (INSTALL, UNINSTALL, CLI, UPDATE):
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{path}: {res.stderr}")

    def test_configured_lures_preserved_in_env_template(self):
        src = INSTALL.read_text()
        self.assertIn('CONFIGURED_LURES="$LURES"', src)
        self.assertIn("LURES=$CONFIGURED_LURES", src)

    def test_optional_units_in_cli_and_rollback(self):
        cli_src = CLI.read_text()
        upd_src = UPDATE.read_text()
        for unit in ("atlas-ice-galah", "atlas-ice-gopot", "atlas-ice-redirect"):
            self.assertIn(unit, cli_src)
            self.assertIn(unit, upd_src)

    def test_uninstall_cleans_leftover_files(self):
        src = UNINSTALL.read_text()
        for target in (
            "/etc/systemd/system/ollama.service.d/atlas-ice.conf",
            "/run/atlas-ice-wall",
            ".atlas-ice.bak",
            ".atlas-ice-bait.bak",
        ):
            self.assertIn(target, src)


if __name__ == "__main__":
    unittest.main()

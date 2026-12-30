"""The part of install.sh that opens the dashboard to the local network, run on its own."""

import pathlib
import re
import subprocess
import unittest

INSTALL = (pathlib.Path(__file__).resolve().parent.parent / "install.sh").read_text()
PART = re.search(r"^DASH_LAN=.*?\|\| DASH_LAN=false$", INSTALL, re.S | re.M).group(0)


def pick(env="", saved="", answer=None, plesk=0):
    script = f"""
CONF=x; PLESK={plesk}; DASH_LAN={env}; getv() {{ echo "{saved}"; }}
ask() {{ printf -v "$1" '%s' "{answer if answer is not None else '$3'}"; }}
{PART}
echo "$DASH_LAN"
"""
    return subprocess.run(["bash", "-euc", script], capture_output=True, text=True).stdout.strip()


class InstallLANTest(unittest.TestCase):
    def test_off_unless_asked(self):
        self.assertEqual(pick(), "false")
        self.assertEqual(pick(answer="yes please"), "false")

    def test_on(self):
        self.assertEqual(pick(answer="true"), "true")
        self.assertEqual(pick(env="true"), "true")

    def test_an_update_keeps_the_choice(self):
        self.assertEqual(pick(saved="true"), "true")
        self.assertEqual(pick(saved="true", plesk=1), "true")

    def test_plesk_is_not_asked(self):
        self.assertEqual(pick(plesk=1, answer="true"), "false")


if __name__ == "__main__":
    unittest.main()

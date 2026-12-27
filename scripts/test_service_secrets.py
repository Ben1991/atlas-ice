"""Each service gets only the secrets it needs: a decoy that got broken into must not
hand over the dashboard password or the API keys.
Run: python3 -m unittest scripts/test_service_secrets.py"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# not secrets: what the decoys hand out on purpose, and a plain name
BAIT = re.compile(r"^(BAIT_|BTC_)|^CS_MACHINE_ID$")
NEEDS = {"shell": {"OPEN_AI_SECRET_KEY"}, "lures": set()}


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


class ServiceSecrets(unittest.TestCase):
    def test_decoys_get_no_real_secret(self):
        block = re.search(r'^cat > "\$SECRETS" <<EOF\n(.*?)^EOF$', read("install.sh"), re.S | re.M).group(1)
        names = re.findall(r"^([A-Z_]+)=", block, re.M)
        self.assertIn("DASH_PASS", names)
        secrets = {n for n in names if not BAIT.search(n)}
        for unit in sorted(os.listdir(os.path.join(ROOT, "systemd"))):
            text = read("systemd", unit)
            name = unit.removeprefix("atlas-ice-").removesuffix(".service")
            if "/secrets.env" not in text or name == "brain":
                continue
            self.assertIn(name, NEEDS, f"{unit} reads secrets.env: say here what it needs")
            unset = set(" ".join(re.findall(r"^UnsetEnvironment=(.*)$", text, re.M)).split())
            self.assertEqual(secrets - unset, NEEDS[name], f"{unit}: UnsetEnvironment is not up to date")


if __name__ == "__main__":
    unittest.main()

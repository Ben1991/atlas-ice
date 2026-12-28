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

    def test_who_needs_the_seed_gets_it(self):
        """The shell and the decoys make the bait passwords, the brain knows them again."""
        text = read("install.sh")
        self.assertIn('BAIT_SEED="${BAIT_SEED:-$(getv BAIT_SEED "$SECRETS")}"; BAIT_SEED="${BAIT_SEED:-$(rand 40)}"', text)
        self.assertRegex(text, r'(?s)cat > "\$SECRETS" <<EOF\n[^<]*\nBAIT_SEED=\$BAIT_SEED\n')
        self.assertEqual(text.count("$BAIT_SEED"), 1, "the seed goes in secrets.env and nowhere else")
        for name in ("brain", "lures", "shell"):
            unit = read("systemd", f"atlas-ice-{name}.service")
            self.assertIn("/secrets.env", unit)
            self.assertNotRegex(unit, r"UnsetEnvironment=.*BAIT_SEED")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""The part of sync.sh that counts the packets stopped by the CrowdSec rules."""
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "sync.sh"), encoding="utf-8").read()
PART = SRC[SRC.index("# The Black ICE around"):]

RULES = """Chain CROWDSEC_CHAIN (1 references)
    pkts      bytes target     prot opt in     out     source               destination
      16      784 DROP       0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set crowdsec-blacklists-1 src /* CrowdSec: CAPI */
      30     1800 DROP       0    --  *      *       0.0.0.0/0            0.0.0.0/0            match-set crowdsec-blacklists-0 src /* CrowdSec: crowdsec */
     500    90000 DROP       0    --  *      *       0.0.0.0/0            0.0.0.0/0            state INVALID
"""


def run(rules):
    with tempfile.TemporaryDirectory() as d:
        for name, out in (("iptables", rules), ("ip6tables", "")):
            p = os.path.join(d, name)
            with open(p, "w") as f:
                f.write("#!/bin/sh\ncat <<'X'\n" + out + "X\n")
            os.chmod(p, 0o755)
        wall = os.path.join(d, "wall")
        env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], WALL_DIR=wall)
        subprocess.run(["bash", "-uc", "set -o pipefail\n" + PART], env=env, check=True)
        try:
            with open(os.path.join(wall, "stopped")) as f:
                return f.read().split()
        except FileNotFoundError:
            return None


class Stopped(unittest.TestCase):
    def test_counts_only_the_crowdsec_rules(self):
        at, n = run(RULES)
        self.assertEqual(n, "46")
        self.assertGreater(int(at), 1700000000)

    def test_no_rules_no_file(self):
        self.assertIsNone(run("Chain INPUT (policy DROP)\n"))


if __name__ == "__main__":
    unittest.main()

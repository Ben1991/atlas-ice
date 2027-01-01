#!/usr/bin/env python3
"""sync.sh: the never-ban list, and the packets stopped by the CrowdSec rules."""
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


class NeverBan(unittest.TestCase):
    """Runs the whole script with a fake cscli that keeps the allowlist in a file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.list, self.dns = os.path.join(d, "list"), os.path.join(d, "dns")
        os.makedirs(os.path.join(d, "bin"))
        open(self.list, "w").close()
        for name, body in {
            "cscli": f"""L={self.list}
case "$1 $2" in
  "allowlists add") grep -qxF "$4" $L || echo "$4" >> $L ;;
  "allowlists remove") grep -vxF "$4" $L > $L.new; mv $L.new $L ;;
esac""",
            # getent ahosts NAME: one "address STREAM name" line each; exit 2 when the name has no answer
            "getent": f"""r=$(awk -v n="$2" '$1 == n {{print $2, "STREAM", n; print $2, "DGRAM", n}}' {self.dns})
[ -n "$r" ] || exit 2
echo "$r\"""",
            "systemctl": "exit 1", "iptables": "", "ip6tables": "",
        }.items():
            f = os.path.join(d, "bin", name)
            with open(f, "w") as out:
                out.write("#!/bin/bash\n" + body + "\n")
            os.chmod(f, 0o755)

    def sync(self, allow, dns):
        d = self.tmp.name
        with open(os.path.join(d, "atlas-ice.env"), "w") as f:
            f.write(f"ALLOWLIST={allow}\n")
        with open(self.dns, "w") as f:
            f.write("".join(f"{n} {ip}\n" for n, ip in dns))
        env = dict(os.environ, PATH=os.path.join(d, "bin") + ":" + os.environ["PATH"], ATLAS_ETC=d, ATLAS_DATA=d, WALL_DIR=os.path.join(d, "wall"))
        r = subprocess.run(["bash", os.path.join(HERE, "sync.sh")], env=env, capture_output=True, text=True)
        self.assertEqual(r.stderr, "")
        with open(self.list) as f:
            return sorted(f.read().split())

    HOME = [("home.example.net", "198.51.100.7")]

    def test_a_failed_lookup_keeps_the_last_address(self):
        self.assertEqual(self.sync("203.0.113.1,home.example.net", self.HOME), ["198.51.100.7", "203.0.113.1"])
        for _ in range(2):
            self.assertEqual(self.sync("203.0.113.1,home.example.net", []), ["198.51.100.7", "203.0.113.1"])

    def test_a_new_answer_replaces_the_address(self):
        self.sync("home.example.net", self.HOME)
        self.sync("home.example.net", [])
        self.assertEqual(self.sync("home.example.net", [("home.example.net", "198.51.100.8")]), ["198.51.100.8"])

    def test_a_name_taken_off_the_list_loses_its_address(self):
        self.sync("203.0.113.1,home.example.net", self.HOME)
        self.sync("203.0.113.1,home.example.net", [])
        self.assertEqual(self.sync("203.0.113.1", []), ["203.0.113.1"])

    def test_first_run_after_the_update_with_no_answer(self):
        # older versions left the addresses, but not which name they came from
        self.sync("203.0.113.1,home.example.net", self.HOME)
        os.unlink(os.path.join(self.tmp.name, "allowlist.names"))
        self.assertEqual(self.sync("203.0.113.1,home.example.net", []), ["198.51.100.7", "203.0.113.1"])

    def test_the_remembered_addresses_are_for_root_only(self):
        self.sync("home.example.net", self.HOME)
        self.assertEqual(os.stat(os.path.join(self.tmp.name, "allowlist.names")).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()

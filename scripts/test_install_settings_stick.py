"""Every setting survives the installer's config step, however many times it runs (#169)."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = (ROOT / "install.sh").read_text()
# from the first question to the two written files, without the CrowdSec installation in between
STEP = SRC[re.search(r"^# -+ config$", SRC, re.M).start():SRC.index('\numask 022\n')]
STEP = re.sub(r"^# -+ CrowdSec$.*?(?=^umask 077$)", "", STEP, flags=re.S | re.M)
ALL = re.search(r'^ALL_LURES="(.*)"', SRC, re.M).group(1)

# a value that is not the default for every setting in the manual
CONF = {
    "TARPIT_PORT": "2022", "SHELL_PORT": "2023", "ALLOWLIST": "198.51.100.7,home.example.net", "DASH_DOMAIN": "ice.example.com",
    "DASH_USER": "netrunner", "DASH_PORT": "8095", "NODE_NAME": "node-7", "BAN_AFTER_CMDS": "9", "BAN_ON_SESSION_END": "false",
    "HUMAN_BAN": "true", "ICE_COMMENTS": "false", "SIEM_EXPORT": "ecs", "SESSION_IDLE_MIN": "20", "OUT_MAX": "9000",
    "SESSION_OUT_MAX": "70000", "BAN_DURATION": "48h", "GEO": "off", "HOME_LAT": "1.5", "HOME_LON": "2.5", "AUTO_UPDATE": "false",
    "PERIMETER": "false", "LURES": "bait,smtp,adb", "LURE_BAN": "false", "BAIT_DOMAINS": "shop.example.com",
    "LURE_HTTP_PORT": "18088", "LURE_ES_PORT": "19200", "LURE_ETH_PORT": "18545", "LURE_REDIS_PORT": "16379", "TELNET_PORT": "2323",
    "MCP_PORT": "18000", "LURE_OLLAMA_PORT": "21434", "LURE_VECTOR_PORT": "16333", "LURE_DOCKER_PORT": "12375",
    "LURE_WEBLOGIC_PORT": "17001", "LURE_PULSAR_PORT": "18080", "LURE_BTC_PORT": "18332", "LURE_SMTP_PORT": "12525",
    "LURE_POP3_PORT": "18110", "LURE_IMAP_PORT": "18143", "LURE_FTP_PORT": "18021", "LURE_ADB_PORT": "15555",
    "GALAH": "true", "GALAH_PORT": "18888", "GALAH_DAILY": "50", "GALAH_IP_DAILY": "5", "GOPOT": "false", "GOPOT_PORT": "18089",
    "GALAH_LOG": "/srv/galah.jsonl", "GOPOT_LOG": "/srv/gopot.log", "ABUSEIPDB_AUTO": "true", "ABUSEIPDB_DAILY": "30",
    "NETCRAFT_EMAIL": "ops@example.com", "URLHAUS_DAILY": "40", "QUICKSAND": "false", "SHELL_ADMIT_AFTER": "0",
    "SHELL_PASSWORD_REALISM": "false", "TARPIT_BAN": "true", "TARPIT_STEPS": "5s,6s,7s", "AI_PROVIDER": "openai", "AI_MODEL": "some-model",
    "AI_BASE_URL": "http://127.0.0.1:9/v1", "AI_REASONING": "none",
    "DASH_LAN": "true", "PUBLIC_PAGE": "true", "AI_VALIDATE": "false", "TRACK_DOMAIN": "mail.example.org",
    "PUBLIC_URL": "https://ice.example.com/atlas-ice",
}
SECRETS = {
    "DASH_PASS": "p1", "OPEN_AI_SECRET_KEY": "sk-test", "ABUSEIPDB_KEY": "a1", "URLHAUS_KEY": "u1", "SPAMHAUS_KEY": "s1", "REPORT_TOKEN": "r1",
    "READ_TOKEN_SHA256": "h1", "BAIT_SEED": "seed", "BAIT_AWS_KEY_ID": "k1", "BAIT_AWS_SECRET": "k2", "BAIT_AI_KEY": "k3",
    "BAIT_ANTHROPIC_KEY": "k4", "BAIT_DEEPSEEK_KEY": "k5", "BAIT_HF_TOKEN": "k6", "BAIT_GH_TOKEN": "k7", "BTC_WALLET_PASS": "w1",
}


def read(path):
    return dict(l.split("=", 1) for l in path.read_text().splitlines() if "=" in l and not l.startswith("#"))


class SettingsStick(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.etc = pathlib.Path(tmp.name)
        self.conf, self.secrets = self.etc / "atlas-ice.env", self.etc / "secrets.env"

    def step(self, env=""):
        script = f"""
ETC={self.etc}; SRC={ROOT}; PLESK=1; YES=1; UPGRADE=0; ALL_LURES={ALL}; REPO=canardu1/atlas-ice; CS_URL=http://127.0.0.1:8099
warn() {{ :; }}; info() {{ :; }}; die() {{ echo "$*" >&2; exit 1; }}
ss() {{ :; }}; systemctl() {{ return 1; }}; who() {{ :; }}; command -v sha256sum >/dev/null || sha256sum() {{ shasum -a 256; }}
{env}
{STEP}
"""
        res = subprocess.run(["bash", "-Eeuo", "pipefail", "-c", script], capture_output=True, text=True,
                             env={"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"})
        self.assertEqual(res.returncode, 0, res.stderr)

    def fill(self, path, values):
        path.write_text("".join(f"{k}={v}\n" for k, v in {**read(path), **values}.items()))

    def test_every_documented_setting_is_covered(self):
        manual = (ROOT / "docs/manual/settings.md").read_text()
        names = {n for line in manual.splitlines() if line.startswith("| `") for n in re.findall(r"`([A-Z][A-Z0-9_]{2,})`", line.split("|")[1])}
        self.assertEqual(names - set(CONF) - set(SECRETS), set())

    def test_a_wrong_public_url_stops_the_installer(self):
        with self.assertRaises(AssertionError) as e:
            self.step("PUBLIC_URL='https://ice.example.com/?x=1'")
        self.assertIn("PUBLIC_URL", str(e.exception))

    def test_settings_stick(self):
        self.step()
        first = read(self.conf)
        for k, v in CONF.items():
            self.assertNotEqual(first.get(k), v, f"{k}: the test needs a value that is not the default")
        self.fill(self.conf, CONF)
        self.fill(self.secrets, SECRETS)
        for _ in range(2):
            self.step()
            conf, sec = read(self.conf), read(self.secrets)
            self.assertEqual({k: conf.get(k) for k in CONF}, CONF)
            self.assertEqual({k: sec.get(k) for k in SECRETS}, SECRETS)

    def test_hand_added_keys_stay_once(self):
        self.step()
        before = self.conf.read_text()
        self.conf.write_text(before + "\nGALAH_LOG=/srv/a=b.jsonl\nnot a setting\n")
        self.step()
        once = self.conf.read_text()
        self.step()
        self.assertEqual(self.conf.read_text(), once)
        self.assertEqual(once.count("GALAH_LOG=/srv/a=b.jsonl\n"), 1)
        self.assertNotIn("not a setting", once)
        self.assertTrue(once.startswith(before.rstrip("\n")))

    def test_first_install_adds_nothing(self):
        self.step()
        self.assertNotIn("by hand", self.conf.read_text())

    def test_never_ban_list_with_spaces(self):
        # the file is also sourced by bash, where "A=x, y" would run y
        self.step('ALLOWLIST=" 198.51.100.7, home.example.net 203.0.113.1,"')
        self.assertEqual(read(self.conf)["ALLOWLIST"], "198.51.100.7,home.example.net,203.0.113.1")


if __name__ == "__main__":
    unittest.main()

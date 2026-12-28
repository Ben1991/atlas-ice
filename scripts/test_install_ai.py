"""The part of install.sh that picks the AI provider, run on its own."""

import pathlib
import re
import subprocess
import unittest

INSTALL = (pathlib.Path(__file__).resolve().parent.parent / "install.sh").read_text()
PART = re.search(r"^default_model\(\).*?^AI_MODEL=\"\"\n.*?\n.*?^esac$", INSTALL, re.S | re.M).group(0)


def pick(provider, key=""):
    script = f"""
TTY=0; warn() {{ echo "warn: $*"; }}; die() {{ echo "die: $*"; exit 1; }}
ask() {{ printf -v "$1" '%s' "$3"; }}; ask_secret() {{ printf -v "$1" '%s' "$3"; }}
D_PROV={provider}; D_KEY={key}; D_MODEL=
{PART}
echo "$AI_PROVIDER|$AI_MODEL|$AI_HOST|$OPEN_AI_SECRET_KEY"
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout.strip().splitlines()[-1]


class InstallAITest(unittest.TestCase):
    def test_claude(self):
        self.assertEqual(pick("claude", "sk-ant-x"), "claude|claude-haiku-5-5||sk-ant-x")
        self.assertEqual(pick("anthropic", "sk-ant-x"), "claude|claude-haiku-5-5||sk-ant-x")

    def test_a_key_never_goes_to_another_provider(self):
        self.assertEqual(pick("claude", "sk-old"), "claude|claude-haiku-5-5||")
        self.assertEqual(pick("openai", "sk-ant-x"), "openai|gpt-4o-mini||")
        self.assertEqual(pick("openai", "sk-old"), "openai|gpt-4o-mini||sk-old")

    def test_unknown(self):
        self.assertTrue(pick("bard").startswith("die:"))


if __name__ == "__main__":
    unittest.main()

"""The part of install.sh that picks the AI provider, run on its own."""

import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text()
PART = re.search(r"^default_model\(\).*?^AI_MODEL=\"\"\n.*?\n.*?^esac$", INSTALL, re.S | re.M).group(0)


def pick(provider, key="", base="", old="", model="", given=""):
    script = f"""
TTY=0; warn() {{ echo "warn: $*"; }}; die() {{ echo "die: $*"; exit 1; }}
ask() {{ printf -v "$1" '%s' "$3"; }}; ask_secret() {{ printf -v "$1" '%s' "$3"; }}
D_PROV={provider}; D_KEY={key}; D_MODEL={model}; D_BASE="{base}"; OLD_BASE="{old}"; GIVEN_KEY={given}; SRC={ROOT}
clear_none() {{ [ "${{!1}}" = none ] && printf -v "$1" "%s" ""; return 0; }}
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

    def test_another_address(self):
        url = "http://192.168.1.20:8000/v1"
        self.assertEqual(pick("openai", "k1", base=url + "/", old=url, model="org/m"), f"openai|org/m|{url}/chat/completions|k1")
        # a saved key belongs to the address it was saved for
        self.assertEqual(pick("openai", "k1", base=url, model="org/m"), f"openai|org/m|{url}/chat/completions|")
        self.assertEqual(pick("openai", "k1", base=url, model="org/m", given="k1"), f"openai|org/m|{url}/chat/completions|k1")
        self.assertEqual(pick("openai", "k1", base="none", old=url, model="org/m"), "openai|gpt-4o-mini||")
        self.assertEqual(pick("deepseek", "k1", old=url), "deepseek|deepseek-chat|https://api.deepseek.com/chat/completions|")
        self.assertTrue(pick("openai", "k1", base="http://llm.example.com/v1", model="m").startswith("die:"))
        self.assertTrue(pick("openai", "k1", base=url).startswith("die:"), "no default model for an unknown service")

    def test_unknown(self):
        self.assertTrue(pick("bard").startswith("die:"))


if __name__ == "__main__":
    unittest.main()

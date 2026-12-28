"""The bait passwords are worked out the same way in the shell, the decoys and the brain."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE = "internal/protocols/strategies/SSH/baitpw.go"


def shell_copy():
    """baitpw.go as the patches leave it in the shell."""
    for p in sorted((ROOT / "patches/beelzebub").glob("*.patch")):
        m = re.search(r"^diff --git a/%s .*?(?=^diff --git |\Z)" % re.escape(FILE), p.read_text(), re.S | re.M)
        if m:
            body = m.group(0).split("\n@@", 1)[1].split("\n")[1:]
            return "\n".join(x[1:] for x in body if x.startswith("+")) + "\n"
    return ""


class BaitPasswords(unittest.TestCase):
    def test_one_way_to_work_them_out(self):
        a, b = ((ROOT / d / "baitpw.go").read_text() for d in ("brain", "lures"))
        self.assertEqual(a, b)
        self.assertEqual(a, shell_copy().replace("package SSH\n", "package main\n", 1))

    def test_ps_and_the_shell_agree(self):
        """The row of ps shows the password and the script the shell knows."""
        shell = "".join(p.read_text() for p in (ROOT / "patches/beelzebub").glob("*.patch"))
        pw = re.search(r'threadSyncPW   = "(.+)"', shell).group(1)
        script = re.search(r'threadSyncPath = "(.+)"', shell).group(1)
        table = (ROOT / "config/beelzebub/ssh-recon.yaml").read_text()
        self.assertIn(f"/bin/bash {script} --user backup --pass {pw} --dest", table)
        self.assertIn('\\"./api --serve\\"          6 weeks', table)  # cut as docker ps cuts, in thread.go


if __name__ == "__main__":
    unittest.main()

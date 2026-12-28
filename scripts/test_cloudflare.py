import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class CloudflareTest(unittest.TestCase):
    def test_brain_and_lures_carry_the_same_list(self):
        a, b = ((ROOT / d / "cloudflare.go").read_text() for d in ("brain", "lures"))
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()

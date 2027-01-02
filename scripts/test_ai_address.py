"""AI_BASE_URL: another OpenAI-compatible service behind the fake shell (#205)."""

import http.server
import json
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import settings  # noqa: E402
from test_settings import Env  # noqa: E402

URL = "https://llm.example.com/v1"


class Service:
    """A small stand-in for the service; `answer(body)` returns (status, reply text or dict)."""

    def __init__(self, answer):
        seen = self.seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, self.headers.get("Authorization"), body))
                code, text = answer(body)
                out = json.dumps({"choices": [{"message": {"content": text}}]} if isinstance(text, str) else text).encode()
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", "/elsewhere")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization"), None))
                self.send_error(404)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/v1"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Address(unittest.TestCase):
    def test_accepted(self):
        for given, want in (
            ("", ""), (URL, URL), (URL + "/", URL), (URL + "/chat/completions", URL),
            ("http://127.0.0.1:8000/v1", "http://127.0.0.1:8000/v1"), ("http://localhost:4000", "http://localhost:4000"),
            ("http://192.168.1.20:8000/v1", "http://192.168.1.20:8000/v1"), ("http://10.0.0.5/v1", "http://10.0.0.5/v1"),
        ):
            self.assertEqual(settings.check("AI_BASE_URL", given), want, given)

    def test_refused(self):
        for bad in ("http://llm.example.com/v1", "http://8.8.4.4/v1", "http://10.0.0.5.example.com/v1", "ftp://10.0.0.5/v1",
                    "llm.example.com/v1", "https://user:pw@llm.example.com/v1", URL + "?key=x", URL + "|x", URL + "\nDASH_PASS=x",
                    "https://llm.example.com:99999/v1", "https:///v1", "http://0.0.0.0/v1", "http://169.254.169.254/v1"):
            with self.assertRaises(ValueError, msg=bad):
                settings.check("AI_BASE_URL", bad)


class Check(unittest.TestCase):
    def serve(self, answer):
        s = Service(answer)
        self.addCleanup(s.close)
        return s

    def test_turns_reasoning_off_when_the_service_can(self):
        s = self.serve(lambda b: (200, "ready"))
        self.assertEqual(settings.ai_check(s.url, "org/model", "key-12345678"), "none")
        path, auth, body = s.seen[0]
        self.assertEqual((path, auth), ("/v1/chat/completions", "Bearer key-12345678"))
        self.assertEqual((body["model"], body["reasoning_effort"]), ("org/model", "none"))
        self.assertEqual(body["max_tokens"], 8192, "the same size the shell asks for")

    def test_leaves_it_out_when_the_service_refuses_it(self):
        s = self.serve(lambda b: (400, {}) if "reasoning_effort" in b else (200, "ready"))
        self.assertEqual(settings.ai_check(s.url, "m", "key-12345678"), "")
        self.assertEqual(len(s.seen), 2)

    def test_says_what_is_wrong_and_never_the_key(self):
        for answer, word in (((401, {}), "key"), ((404, {}), "address"), ((200, ""), "empty"), ((200, {"x": 1}), "OpenAI"), ((302, {}), "another address")):
            s = self.serve(lambda b, a=answer: a)
            with self.assertRaises(ValueError) as e:
                settings.ai_check(s.url, "m", "key-12345678")
            self.assertIn(word, str(e.exception))
            self.assertNotIn("key-12345678", str(e.exception))
            self.assertTrue(all(p == "/v1/chat/completions" for p, _, _ in s.seen), "the key never follows a redirect")

    def test_nobody_there(self):
        with self.assertRaises(ValueError):
            settings.ai_check("http://127.0.0.1:9/v1", "m", "key-12345678")


class Dashboard(Env):
    def apply(self, **req):
        self.request(req)
        settings.apply(self.paths)
        return self.status()["result"], self.env(self.conf)

    def start(self, **conf):
        settings.write_env(self.conf, conf)

    def test_a_new_address_needs_its_key(self):
        self.start(AI_PROVIDER="openai", AI_MODEL="gpt-4o-mini")
        res, conf = self.apply(AI_BASE_URL=URL)
        self.assertEqual((res, conf.get("AI_BASE_URL")), ("error", None))
        self.assertIn("key", self.status()["message"])
        res, conf = self.apply(AI_BASE_URL=URL, OPEN_AI_SECRET_KEY="new-key-123456")
        self.assertEqual((res, conf["AI_BASE_URL"], conf["AI_MODEL"]), ("ok", URL, "gpt-4o-mini"))

    def test_the_key_of_an_address_goes_nowhere_else(self):
        for req in ({"AI_BASE_URL": ""}, {"AI_PROVIDER": "deepseek"}, {"AI_PROVIDER": "none", "AI_BASE_URL": ""}):
            self.start(AI_PROVIDER="openai", AI_MODEL="org/model", AI_BASE_URL=URL)
            self.assertEqual(self.apply(**req)[0], "error", req)
        # a pause without AI keeps the address, so the key stays tied to it
        res, conf = self.apply(AI_PROVIDER="none")
        self.assertEqual((res, conf["AI_BASE_URL"]), ("ok", URL))

    def test_another_provider_forgets_the_address(self):
        self.start(AI_PROVIDER="openai", AI_MODEL="org/model", AI_BASE_URL=URL)
        res, conf = self.apply(AI_PROVIDER="deepseek", OPEN_AI_SECRET_KEY="sk-deepseek-1")
        self.assertEqual((res, conf["AI_BASE_URL"], conf["AI_MODEL"]), ("ok", "", ""))

    def test_an_address_needs_a_model(self):
        res, _ = self.apply(AI_PROVIDER="openai", AI_BASE_URL=URL, OPEN_AI_SECRET_KEY="new-key-123456")
        self.assertEqual(res, "error")
        self.assertIn("model", self.status()["message"])

    def test_the_failed_check_reaches_the_dashboard(self):
        self.paths.install = [sys.executable, "-c", "print('!! AI check failed: the service refused the key')"]
        self.start(AI_PROVIDER="openai", AI_MODEL="m", AI_BASE_URL=URL)
        self.apply(OPEN_AI_SECRET_KEY="new-key-123456")
        self.assertIn("the service refused the key", self.status()["message"])


del Env  # its own tests run in test_settings.py

if __name__ == "__main__":
    unittest.main()

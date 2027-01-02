#!/usr/bin/env python3
"""ATLAS//ICE settings helper, run as root by atlas-ice-settings.service.

The dashboard (the brain, an unprivileged user) can only write a request file. This
helper reads it without following links, accepts only the settings listed in FIELDS,
validates every value, updates /etc/atlas-ice/atlas-ice.env and secrets.env, then runs
the installer non-interactively (like `atlas-ice reconfigure`) to apply them. It writes a
status file the dashboard reads: values, which secrets are set (never the secrets), and
the result of the last apply.

    settings.py apply    consume the request, apply it, write the status
    settings.py status   write the status from the current files
    settings.py ai-url URL   print the tidied address of an AI service, or say why it cannot be used
    settings.py ai-check     one real question to that service (AI_BASE_URL, AI_MODEL and the key
                             from the environment); prints the AI_REASONING value to use
"""

import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

REQUEST = "settings-request.json"
STATUS = "settings.json"
MAX_REQUEST = 16 * 1024

BOOL = r"^(true|false)$"
# name: (file, check) where check is a regex or (min, max) for integers
FIELDS = {
    "AI_PROVIDER": ("conf", r"^(deepseek|openai|claude|ollama|none)$"),
    "AI_MODEL": ("conf", r"^[A-Za-z0-9._:/-]{0,64}$"),
    "AI_BASE_URL": ("conf", r"^(https?://(\[[0-9A-Fa-f:]{2,39}\]|[A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?(/[A-Za-z0-9._/-]{0,200})?)?$"),
    "ALLOWLIST": ("conf", r"^[A-Za-z0-9.:/,-]{0,500}$"),
    "BAN_AFTER_CMDS": ("conf", (1, 100)),
    "SHELL_ADMIT_AFTER": ("conf", (0, 20)),
    "SHELL_PASSWORD_REALISM": ("conf", BOOL),
    "BAN_ON_SESSION_END": ("conf", BOOL),
    "HUMAN_BAN": ("conf", BOOL),
    "ICE_COMMENTS": ("conf", BOOL),
    "SIEM_EXPORT": ("conf", r"^(off|sentinel|ecs)$"),
    "SESSION_IDLE_MIN": ("conf", (1, 1440)),
    "OUT_MAX": ("conf", (1024, 1048576)),
    "SESSION_OUT_MAX": ("conf", (4096, 8388608)),
    "LURE_BAN": ("conf", BOOL),
    "TARPIT_BAN": ("conf", BOOL),
    "PUBLIC_PAGE": ("conf", BOOL),
    "ABUSEIPDB_AUTO": ("conf", BOOL),
    "ABUSEIPDB_DAILY": ("conf", (1, 1000)),
    "URLHAUS_DAILY": ("conf", (1, 1000)),
    "NETCRAFT_EMAIL": ("conf", r"^([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24})?$"),
    "GALAH": ("conf", BOOL),
    "GALAH_DAILY": ("conf", (1, 5000)),
    "GALAH_IP_DAILY": ("conf", (1, 500)),
    "GOPOT": ("conf", BOOL),
    # secrets: write-only, "" removes
    "OPEN_AI_SECRET_KEY": ("secrets", r"^[A-Za-z0-9._-]{8,200}$"),
    "ABUSEIPDB_KEY": ("secrets", r"^[A-Za-z0-9]{20,200}$"),
    "URLHAUS_KEY": ("secrets", r"^[A-Za-z0-9]{20,200}$"),
    "SPAMHAUS_KEY": ("secrets", r"^[A-Za-z0-9._=+/~-]{16,2000}$"),
    "BAIT_AWS_KEY_ID": ("secrets", r"^AKIA[A-Z0-9]{16}$"),
    "BAIT_AWS_SECRET": ("secrets", r"^[A-Za-z0-9/+]{40}$"),
    "BAIT_AI_KEY": ("secrets", r"^[A-Za-z0-9_-]{20,200}$"),
    "PUBLIC_URL": ("conf", r"^(https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._/-]{0,200})?)?$"),
    "TRACK_DOMAIN": ("conf", r"^([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)?$"),
}
DEFAULTS = {"AI_PROVIDER": "deepseek", "BAN_AFTER_CMDS": "6", "SHELL_ADMIT_AFTER": "3", "BAN_ON_SESSION_END": "true",
            "HUMAN_BAN": "false", "ICE_COMMENTS": "true", "SIEM_EXPORT": "off", "SESSION_IDLE_MIN": "15", "OUT_MAX": "131072", "SESSION_OUT_MAX": "524288",
            "SHELL_PASSWORD_REALISM": "true",
            "LURE_BAN": "true", "TARPIT_BAN": "false", "PUBLIC_PAGE": "false", "ABUSEIPDB_AUTO": "false", "ABUSEIPDB_DAILY": "200",
            "URLHAUS_DAILY": "100", "GALAH": "false", "GALAH_DAILY": "200", "GALAH_IP_DAILY": "20", "GOPOT": "true"}


@dataclass
class Paths:
    etc: str = field(default_factory=lambda: os.environ.get("ATLAS_ETC", "/etc/atlas-ice"))
    data: str = field(default_factory=lambda: os.environ.get("ATLAS_DATA", "/var/lib/atlas-ice"))
    log: str = "/var/log/atlas-ice/settings-apply.log"
    install: list = field(default_factory=lambda: ["bash", "/opt/atlas-ice/current/install.sh", "--yes"])

    def file(self, which):
        return os.path.join(self.etc, "atlas-ice.env" if which == "conf" else "secrets.env")


def read_env(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.rstrip("\n")
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    out[k] = v
    except FileNotFoundError:
        pass
    return out


def write_env(path, changes):
    """Set keys in an env file, keeping every other line, its owner and its mode."""
    try:
        st = os.stat(path)
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        st, lines = None, []
    done, out = set(), []
    for line in lines:
        k = line.split("=", 1)[0] if "=" in line else None
        if k in changes:
            if k not in done:
                out.append(f"{k}={changes[k]}")
                done.add(k)
            continue
        out.append(line)
    out += [f"{k}={v}" for k, v in changes.items() if k not in done]
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".settings-")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(out) + "\n")
    if st:
        os.chmod(tmp, stat_mode(st))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
    os.replace(tmp, path)


def stat_mode(st):
    return st.st_mode & 0o7777


def check(name, value):
    """Return the normalized value, or raise ValueError naming the setting (never the value)."""
    if name not in FIELDS:
        raise ValueError(f"{name[:40]!r} is not a setting the dashboard can change")
    if isinstance(value, bool):
        value = "true" if value else "false"
    elif isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        raise ValueError(f"{name}: invalid value")
    value = value.strip()
    which, rule = FIELDS[name]
    if which == "secrets" and value == "":
        return value
    if name == "ALLOWLIST":
        value = re.sub(r"[ \t,]+", ",", value).strip(",")
    if isinstance(rule, tuple):
        if not re.fullmatch(r"[0-9]{1,9}", value) or not rule[0] <= int(value) <= rule[1]:
            raise ValueError(f"{name}: must be a number from {rule[0]} to {rule[1]}")
        value = str(int(value))
    elif not re.fullmatch(rule, value):
        raise ValueError(f"{name}: invalid value")
    return ai_url(value) if name == "AI_BASE_URL" else value


PRIVATE = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7")]


def ai_url(value):
    """The address of an OpenAI-compatible service, without the path of the single call. The key
    travels there, so it is https, or plain http to this machine or a private address."""
    if not value:
        return ""
    if not re.fullmatch(FIELDS["AI_BASE_URL"][1], value):
        raise ValueError("AI_BASE_URL: write an address like https://llm.example.com/v1")
    value = re.sub(r"/chat/completions/?$", "", value).rstrip("/")
    u = urllib.parse.urlsplit(value)
    try:
        u.port
    except ValueError:
        raise ValueError("AI_BASE_URL: the port is not valid")
    if u.scheme == "http" and u.hostname != "localhost":
        try:
            private = any(ipaddress.ip_address(u.hostname) in n for n in PRIVATE)
        except ValueError:
            private = False
        if not private:
            raise ValueError("AI_BASE_URL: the API key goes there, so use https (http only for localhost or a private IP address)")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None  # the key goes to the address the owner wrote and nowhere else


def ai_check(url, model, key, timeout=25):
    """Ask the service one question, as the fake shell does. Returns the AI_REASONING to use: "none" when
    the service can skip reasoning (quicker and cheaper answers), "" when it does not know the option."""
    opener = urllib.request.build_opener(NoRedirect)

    def ask(extra):
        body = {"model": model, "max_tokens": 8192, "stream": False,
                "messages": [{"role": "user", "content": "Reply with the single word: ready"}], **extra}
        req = urllib.request.Request(url + "/chat/completions", json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "Authorization": "Bearer " + key,
                                      "User-Agent": "atlas-ice"})
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read(1 << 20))["choices"][0]["message"]["content"]

    try:
        effort = "none"
        try:
            text = ask({"reasoning_effort": effort})
        except urllib.error.HTTPError as e:
            if e.code not in (400, 422):
                raise
            effort = ""
            text = ask({})
    except urllib.error.HTTPError as e:
        why = {401: "the service refused the key, or does not know the model", 403: "the service refused the key",
               404: "no such address or model", 400: "the service refused the request: check the model",
               422: "the service refused the request: check the model", 429: "too many requests, or no credit left"}.get(e.code)
        if 300 <= e.code < 400:
            why = "it sends to another address: write the final one"
        raise ValueError(f"{why or 'the service has a problem'} (HTTP {e.code})")
    except (KeyError, IndexError, TypeError, ValueError):
        raise ValueError("the answer is not in the OpenAI format: check the address")
    except OSError:
        raise ValueError("the service cannot be reached: check the address")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("the model sent an empty answer: try another one")
    return effort


def read_request(p):
    path = os.path.join(p.data, REQUEST)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError:
        os.unlink(path)
        raise ValueError("the request is not a plain file")
    try:
        if not os.path.stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("the request is not a plain file")
        raw = os.read(fd, MAX_REQUEST + 1)
    finally:
        os.close(fd)
        os.unlink(path)
    if len(raw) > MAX_REQUEST:
        raise ValueError("the request is too large")
    try:
        req = json.loads(raw)
    except ValueError:
        raise ValueError("the request is not valid JSON")
    if not isinstance(req, dict):
        raise ValueError("the request is not a JSON object")
    return req


def snapshot(p):
    conf, sec = read_env(p.file("conf")), read_env(p.file("secrets"))
    values = {k: conf.get(k, DEFAULTS.get(k, "")) for k, (w, _) in FIELDS.items() if w == "conf"}
    secrets = {k: bool(sec.get(k, "")) for k, (w, _) in FIELDS.items() if w == "secrets"}
    return values, secrets


def write_status(p, state="idle", result="", message="", keep=True):
    prev = {}
    if keep:
        try:
            with open(os.path.join(p.data, STATUS)) as f:
                prev = json.load(f)
        except (OSError, ValueError):
            prev = {}
    values, secrets = snapshot(p)
    st = {"values": values, "secrets": secrets, "state": state,
          "result": result or prev.get("result", ""), "message": message if result else prev.get("message", ""),
          "applied": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) if result else prev.get("applied", "")}
    fd, tmp = tempfile.mkstemp(dir=p.data, prefix=".settings-")
    with os.fdopen(fd, "w") as f:
        json.dump(st, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(p.data, STATUS))  # replaces a link, never writes through it


def apply(p):
    try:
        req = read_request(p)
    except ValueError as e:
        write_status(p, result="error", message=str(e))
        return
    if req is None:
        return
    try:
        clean = {k: check(k, v) for k, v in req.items()}
        conf, sec = read_env(p.file("conf")), read_env(p.file("secrets"))
        merged = {**sec, **{k: v for k, v in clean.items() if FIELDS[k][0] == "secrets"}}
        if bool(merged.get("BAIT_AWS_KEY_ID")) != bool(merged.get("BAIT_AWS_SECRET")):
            raise ValueError("BAIT_AWS_KEY_ID and BAIT_AWS_SECRET go together: set both or neither")
        prov, key = clean.get("AI_PROVIDER", conf.get("AI_PROVIDER", "deepseek")), merged.get("OPEN_AI_SECRET_KEY", "")
        if ("AI_PROVIDER" in clean or "OPEN_AI_SECRET_KEY" in clean) and key and prov in ("deepseek", "openai", "claude"):
            # one provider's key must not be sent to another
            if (prov == "claude") != key.startswith("sk-ant-"):
                raise ValueError("The API key belongs to another AI provider: enter the key of the one you chose "
                                 "(a Claude key starts with sk-ant-)")
        old_url = conf.get("AI_BASE_URL", "")
        # "none" and "ollama" use no key: they leave the address as it is, so the saved key stays tied to it
        url = "" if prov in ("deepseek", "claude") else clean.get("AI_BASE_URL", old_url)
        if url != old_url:
            if key and not clean.get("OPEN_AI_SECRET_KEY"):
                raise ValueError("The saved API key belongs to another address: enter the key for the new one")
            clean["AI_BASE_URL"] = url
            if not url and "AI_MODEL" not in clean:
                clean["AI_MODEL"] = ""
        elif "AI_BASE_URL" in clean:
            clean["AI_BASE_URL"] = url
        if "AI_PROVIDER" in clean and clean["AI_PROVIDER"] != conf.get("AI_PROVIDER", "deepseek") and "AI_MODEL" not in clean:
            clean["AI_MODEL"] = ""  # the installer picks the new provider's default model
            clean["AI_VALIDATE"] = ""  # and recomputes the injection check for it
        if prov == "openai" and url and not clean.get("AI_MODEL", conf.get("AI_MODEL", "")):
            raise ValueError("Write the model too: another service has no default one")
    except ValueError as e:
        write_status(p, result="error", message=str(e))
        return
    if not clean:
        write_status(p, result="ok", message="Nothing to change.")
        return
    write_status(p, state="applying")
    for which in ("conf", "secrets"):
        ch = {k: v for k, v in clean.items() if FIELDS.get(k, ("conf",))[0] == which}
        if ch:
            write_env(p.file(which), ch)
    os.makedirs(os.path.dirname(p.log), exist_ok=True)
    # never install Ollama from the dashboard: that stays a choice made at the terminal
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LANG": "C.UTF-8",
           "OLLAMA_INSTALL": "no", "ATLAS_SETTINGS_APPLY": "1"}
    try:
        with open(p.log, "w") as log:
            rc = subprocess.run(p.install, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                env=env, timeout=900).returncode
    except subprocess.TimeoutExpired:
        rc = "timeout"
    if rc == 0:
        done = "Applied: " + ", ".join(sorted(k for k in clean if k in FIELDS))
        with open(p.log, errors="replace") as log:
            bad = re.search(r"AI check failed: ([^\n]{1,300})", log.read())
        write_status(p, result="ok", message=f"{done}. But the AI did not answer: {bad.group(1)}" if bad else done)
    else:
        write_status(p, result="error", message=f"The installer failed (exit {rc}): see {p.log}")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    p = Paths()
    if cmd == "apply":
        apply(p)
    elif cmd == "status":
        if os.environ.get("ATLAS_SETTINGS_APPLY"):
            # the installer, run by apply(): leave "applying" in place until apply() writes the result
            write_status(p, state="applying")
        else:
            write_status(p)
    elif cmd in ("ai-url", "ai-check"):
        env = os.environ.get
        try:
            print(ai_url(sys.argv[2] if len(sys.argv) > 2 else "") if cmd == "ai-url"
                  else ai_check(env("AI_BASE_URL", ""), env("AI_MODEL", ""), env("OPEN_AI_SECRET_KEY", "")))
        except ValueError as e:
            sys.exit(str(e))
    else:
        sys.exit("usage: settings.py apply|status|ai-url|ai-check")


if __name__ == "__main__":
    main()

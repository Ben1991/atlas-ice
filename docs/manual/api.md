# Dashboard API

Read what the dashboard knows from a small display, a script or another program.

[← README](../../README.md) · [The main deck](dashboard.md) · [Settings and rules](settings.md)

ATLAS//ICE exposes the dashboard's private, read-only state as JSON. This is the same data the built-in dashboard uses, so a client can poll it for a small telemetry panel, a kiosk view, or an external monitor. The response is intentionally broad; clients should read only the fields they need and ignore fields they do not recognize.

## `GET /api/state`

The endpoint returns the current dashboard state. It accepts no query parameters and returns `application/json` with `Cache-Control: no-store`.

```bash
curl --fail-with-body --silent --show-error \
  --user 'admin:YOUR_DASHBOARD_PASSWORD' \
  http://127.0.0.1:8090/api/state
```

For example, a small display client can extract just the values it needs:

```bash
curl --silent --user 'admin:YOUR_DASHBOARD_PASSWORD' \
  http://127.0.0.1:8090/api/state \
  | jq '{active: .now, time_wasted_seconds: .seconds, bans: .bans, shell_sessions: .ai, community: .community}'
```

Get the generated password with `sudo atlas-ice password`. Replace `admin` if `DASH_USER` was configured with another name. Authentication uses HTTP Basic Auth and the same credentials as the dashboard. The private endpoint is loopback-only by default; `DASH_LAN=true` exposes it to private IPv4 clients as described in the [dashboard manual](dashboard.md#the-dashboard). Basic Auth does not encrypt traffic, so use the default loopback listener or an SSH tunnel on untrusted networks.

The private response includes these top-level fields:

| Field | Type | Meaning |
|---|---|---|
| `version` | string | Installed ATLAS//ICE version. |
| `now` | integer | Connections held in the SSH tarpit right now. Other traps are not counted. |
| `seconds` | number | Total time, in seconds, attackers have spent in traps. |
| `bans` | integer | Recorded ban count. |
| `ai` | integer | AI-shell sessions started. This is a cumulative counter, not the number open right now. |
| `stages` | integer array `[3]` | Event counts for the dashboard's three kill-chain stages in order: tarpit, decoy/shell, ban. |
| `community` | integer | Number of attacker addresses in the community list. |
| `countries` | object | Map from country code to `{name, n}`, where `n` is the event count. |
| `decoys` | object | Map from trap ID to its counters and recent-hour summary. See below. |
| `armed` | string array | Trap IDs configured to run on this host. A missing trap may be unarmed rather than quiet. |
| `home` | object | `{lat, lon, name}` for this node's configured location and display name. |
| `feed` | event array or `null` | The latest dashboard events, newest first. Includes operator actions and attack events. |
| `live` | session array | Current fake-shell sessions and their latest commands. |
| `replay` | command array or `null` | Commands from the last completed shell session. |
| `replayIp` | string | Address associated with that replay. Treat it as sensitive data. |
| `replayInfo` | object or `null` | Summary of the last session, including start/end, command count and whether it is banned. |
| `game` | object | Progression state: XP, level, rank, streak, achievements, weekly challenges and today's counters. |
| `bestiary` | object | Species catalog, recent attacker cards and trophies. |
| `walls` | object | Current and previous wall-of-shame summaries. |
| `families` | array | Attacker groups linked by shared infrastructure or behavior. |
| `bosses` | array or `null` | Recent sessions classified as human-like operators. |
| `public` | boolean | `false` for this authenticated endpoint. |

On a fresh install `feed`, `replay`, `replayInfo` and `bosses` are `null` until there is something to show, not empty arrays.

Decoy keys vary with the installed traps. One key is different: `decoys.mazePages` is a plain number, the pages served by the web maze, so skip it when you loop over the decoys. Any other value can contain `hits` (all interactions), `big` (higher-signal interactions), `last` (latest interaction time), `extra` (trap-specific count), `hrs` (24 hourly buckets, oldest first), `hrAt` (Unix hour for the last bucket), and `lastBig` (latest higher-signal interaction time). For example, `decoys.ssh.hits` and `decoys.redis.hits` count different traps. A missing key means that decoy has no saved counter yet; check `armed` to distinguish an unconfigured trap.

Each object in `feed` has this shape:

```json
{
  "t": "2026-12-30T08:30:00Z",
  "stage": 1,
  "ip": "198.51.100.24",
  "msg": "trapped in the fake SSH banner",
  "cc": "DE",
  "country": "Germany",
  "decoy": "tarpit",
  "action": "connect",
  "lat": 53.55,
  "lon": 9.99
}
```

For attack events `kind` is omitted; operator events can use values such as `report`, `unban` or `error`. `decoy`, `action` and `port` are optional. `lat` and `lon` may be `null` when geolocation is unavailable. Shell session entries in `live` include an `id`, `ip`, `country`, `start`, `last`, `cmds`, `intents` and optional flags such as `oneOff`, `idle` and `human`. A command contains `cmd` and `out`, and may include `trunc` when output was shortened.

## `GET /api/timelapse`

Use this endpoint alongside `/api/state` when a display needs a seven-day trend. It returns `{from, to, events, unplaced, home}`. `from` and `to` are Unix timestamps in seconds. Each entry in `events` and `unplaced` is a compact array `[unix_seconds, latitude, longitude, stage]`. `events` has a known location; `unplaced` records attacks without one, with latitude and longitude set to zero. Both arrays cover up to seven days. Count both arrays for a complete attack total; use only `events` when plotting locations on a map.

## Read-only token

A display or another program should not hold the dashboard password, which can also change settings. Give it a token that opens a few numbers and nothing else:

```bash
sudo atlas-ice token new       # create it, or replace it: the old one stops working
sudo atlas-ice token revoke    # turn it off
```

The token is shown once; only its hash is kept on the server. There is one token at a time, and both commands restart the dashboard service for a moment. Until you create one, the two addresses below answer `404`.

```bash
curl -H 'Authorization: Bearer YOUR_TOKEN' http://127.0.0.1:8090/api/bridge/v1/state
```

| Address | Answer |
|---|---|
| `GET /api/bridge/v1/state` | `{"now":0,"seconds":97200,"bans":212,"ai":3,"community":15045,"stages":[1,2,3],"decoys":{"ssh":{"hits":18}}}` |
| `GET /api/bridge/v1/timelapse` | `{"attacks_7d":22}` |

The fields mean the same as in `GET /api/state`. `attacks_7d` counts `events` and `unplaced` together, like the Signal deck. No attacker address, command or session is ever included. Like the dashboard, the addresses answer on the server itself, and on the local network with `DASH_LAN=true`; there the token travels unencrypted.

## Responses and client behavior

| Status | Meaning |
|---|---|
| `200` | JSON response. |
| `401` | Missing or incorrect dashboard credentials, or read-only token. |
| `429` | Too many distinct incorrect passwords; retry after the `Retry-After` header. |
| `404` | The public twin is disabled, no read-only token was created, or the requested path does not exist. |

There is no separate API version field or pagination on these endpoints. Poll at a modest interval (around 10–15 seconds is suitable for a display), do not cache responses, and tolerate optional or newly added fields. The private response contains attacker IP addresses, shell commands and other operational details; keep the password private and do not forward the response to a public display or third-party service.

If `PUBLIC_PAGE=true`, a sanitized unauthenticated counterpart is available at `GET /public/api/state` and `GET /public/api/timelapse`. It masks addresses and leaves out operator actions. **It still shows what attackers type in the fake shell**: `live` and `replay` are there, with the sensitive parts of commands and answers filtered out. The public response is designed for the public website; use the private API when a client needs full IP addresses, operator events or shell-session details.

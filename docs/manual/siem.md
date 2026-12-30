# Events for a SIEM

Send what the traps see to Microsoft Sentinel, Elastic, Splunk or another security monitoring system.

[← README](../../README.md) · [Settings and rules](settings.md)

> **In short:** choose a format in the dashboard's Settings, under *Events for a SIEM*. ATLAS//ICE then writes a file, and your SIEM's own agent picks it up. No password or key of your SIEM is ever stored next to the traps.

[Turn it on](#turn-it-on) · [Export by hand](#export-by-hand) · [What is in an event](#what-is-in-an-event) · [Microsoft Sentinel](#microsoft-sentinel) · [Elastic, Splunk and others](#elastic-splunk-and-others)

## Turn it on

In Settings, choose a format and press *Save and apply*. Or set `SIEM_EXPORT` in `/etc/atlas-ice/atlas-ice.env` and run `sudo atlas-ice restart`.

| `SIEM_EXPORT` | For |
|---|---|
| `off` | no file (default) |
| `sentinel` | Microsoft Sentinel: one flat object per line, because Azure Monitor does not take nested JSON |
| `ecs` | everything that reads the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) |

The files are `/var/lib/atlas-ice/siem/atlas-ice-YYYY-MM-DD.jsonl`: one per UTC day, one event per line, kept 7 days. Choose the format before you connect the agent: a change in the middle of the day leaves both formats in that day's file.

Every attack and every ban or unban goes in. Your reports to AbuseIPDB and the like stay out.

**Treat the files as personal data.** They hold attackers' addresses and what they typed, including the passwords they tried. Only root and the `atlas-ice` user can read them. Your SIEM keeps its copy for as long as you tell it to.

## Export by hand

For a ticket or a report you don't need any of this. Open **Full log** in the dashboard, search or filter, choose a format and press **Export**. You get everything that matches from the last 90 days, newest first, also with `SIEM_EXPORT` off. In the CSV, a text that a spreadsheet would run as a formula gets an apostrophe in front.

Events from before v1.47.0 have no decoy, action or port, so their severity is only a rough guess.

## What is in an event

| `sentinel` | `ecs` | Meaning |
|---|---|---|
| `TimeGenerated` | `@timestamp` | when, in UTC |
| `Severity` | `event.severity` | `Low` (21), `Medium` (47) or `High` (73) |
| `Decoy` | `atlas_ice.decoy` | which trap: `ssh`, `redis`, `docker`…; empty for a ban |
| `EventAction` | `atlas_ice.action` | what was done: `login`, `command`, `delete`, `ban`… |
| `Message` | `message` | the line you see in the dashboard |
| `SourceIp`, `SourceCountry` | `source.ip`, `source.geo` | who; the country is empty when unknown |
| `DestinationPort` | `destination.port` | the port, or `0` (left out in `ecs`) when it is not known, as for the web traps |
| `Blocked` | `atlas_ice.blocked` | true on the event of the ban itself |
| `Sensor`, `SensorVersion` | `observer.name`, `observer.version` | your node name and the ATLAS//ICE version |

In `ecs`, `event.action` joins the two: `redis.flush`.

| Severity | When |
|---|---|
| Low | only looked or connected; also our own bans |
| Medium | tried passwords, took fake data, typed commands that only look around |
| High | tried to do damage or bring something in, or used something stolen from the baits |

These levels rate what the visitor tried to do. Nobody can do real damage in a decoy, so High does not mean your server was hurt.

## Microsoft Sentinel

You need an Azure subscription, a Log Analytics workspace with Sentinel, and permission to create tables and data collection rules. Azure charges for the data it takes in.

**1. Connect the server.** A server outside Azure must first be connected with [Azure Arc](https://learn.microsoft.com/en-us/azure/azure-arc/servers/overview).

**2. Create the table** from Azure Cloud Shell (PowerShell). Fill in the four values on top:

```powershell
$sub = "SUBSCRIPTION-ID"; $rg = "RESOURCE-GROUP"; $ws = "WORKSPACE"; $table = "AtlasIce_CL"

$body = @{ properties = @{ schema = @{ name = $table; columns = @(
  @{ name = "TimeGenerated";   type = "dateTime" }
  @{ name = "Computer";        type = "string" }
  @{ name = "Severity";        type = "string" }
  @{ name = "EventAction";     type = "string" }
  @{ name = "Decoy";           type = "string" }
  @{ name = "Message";         type = "string" }
  @{ name = "SourceIp";        type = "string" }
  @{ name = "SourceCountry";   type = "string" }
  @{ name = "DestinationPort"; type = "int" }
  @{ name = "Blocked";         type = "boolean" }
  @{ name = "Sensor";          type = "string" }
  @{ name = "SensorVersion";   type = "string" }
) } } } | ConvertTo-Json -Depth 6

Invoke-AzRestMethod -Method PUT -Payload $body -Path "/subscriptions/$sub/resourcegroups/$rg/providers/microsoft.operationalinsights/workspaces/$ws/tables/${table}?api-version=2021-12-01-preview"
```

**3. Create the data collection rule.** In Azure Monitor, create a rule for this server with the data source *Custom JSON Logs*:

| Field | Value |
|---|---|
| File pattern | `/var/lib/atlas-ice/siem/atlas-ice-*.jsonl` |
| Table name | `AtlasIce_CL` |
| Transform | `source` |
| JSON schema | the columns above, without `Computer` |

Creating the rule in the portal also installs the Azure Monitor Agent on the server. Microsoft's page: [Collect JSON file from virtual machine](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-log-json).

**4. Check.** After a few minutes, in Logs:

```kusto
AtlasIce_CL | where TimeGenerated > ago(1h) | sort by TimeGenerated desc
```

**5. Make it raise incidents.** A scheduled analytics rule to start from: one row per address that tried something serious. Map `SourceIp` to the IP entity.

```kusto
AtlasIce_CL
| where Severity == "High"
| summarize Events = count(), Decoys = make_set(Decoy), Example = any(Message), First = min(TimeGenerated), Last = max(TimeGenerated) by SourceIp, Sensor
```

More useful still: an address that touched a decoy and also shows up on your real systems. Join `SourceIp` with your firewall or sign-in tables.

**Nothing arrives?** See that today's file exists and grows, then that the pattern and the column names are exactly those above.

> This follows Microsoft's documentation and has not been tried on a live Sentinel yet. If you try it, [tell us how it went](https://github.com/canardu1/atlas-ice/issues).

## Elastic, Splunk and others

Set `SIEM_EXPORT=ecs` and point the agent at `/var/lib/atlas-ice/siem/atlas-ice-*.jsonl`, one JSON object per line, with `@timestamp` as the time. The agent must run as root or be allowed to read that folder.

For Filebeat:

```yaml
filebeat.inputs:
  - type: filestream
    id: atlas-ice
    paths: ["/var/lib/atlas-ice/siem/atlas-ice-*.jsonl"]
    parsers:
      - ndjson: {target: "", overwrite_keys: true}
```

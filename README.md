# 🛡️ AegisSOC — SOC Automation Tool

An end-to-end **Security Operations Center (SOC) Automation Platform** built in Python, combining **Multi-Source Log Ingestion**, **Sigma-Style Stateless & Stateful Correlation**, **Threat Intelligence Enrichment**, **YAML-Driven SOAR Playbooks**, **SQLite Case Management**, a **Rich CLI & Live TUI**, and a **Real-Time Starlette ASGI Web Dashboard & REST API**.

> AegisSOC starts in dry-run mode. Live containment requires a configured gateway and records success after the gateway confirms application.

---

## Architecture

```mermaid
flowchart LR
    Logs["Multi-Source Logs<br/>Syslog/SSH · Nginx/Apache<br/>UFW/iptables · Endpoint · CloudTrail"] --> Parsers["LogParserRegistry<br/>& IOC Extractor"]
    Parsers --> Correlator["CorrelationEngine<br/>Stateless + Sliding-Window + Sequence"]
    Correlator --> Enrich["EnrichmentEngine<br/>Local Feeds · VT · AbuseIPDB · OTX<br/>+ SQLite TTL Cache"]
    Enrich --> Cases["SOCDatabase (SQLite WAL)<br/>Alerts · Incident Cases · Audit Log"]
    Enrich --> Playbooks["PlaybookEngine (YAML SOAR)<br/>block_ip · quarantine_host<br/>disable_user · create_case · send_alert"]
    Playbooks --> Sinks["Notifications<br/>Slack · Discord · Webhook · SMTP · JSONL"]
    Cases --> API["Starlette + Uvicorn API<br/>REST · OpenAPI /docs · Live SSE"]
    API --> UI["Dark-Mode SOC Web Dashboard"]
    Cases --> CLI["Rich CLI & Live Watch TUI"]
```

---

## Key Features

### 1. Multi-Source Log Parsers & IOC Extraction (`src/soc_auto/parsers/`)
- **Linux Syslog / Auth (`syslog_auth.py`)**: `sshd` failed/invalid/accepted logins, `sudo` command execution, `useradd` persistence, PAM auth failures.
- **Web Access Logs (`web_access.py`)**: Nginx / Apache Combined & Common logs, status codes, URLs, and scanner User-Agent tagging (`sqlmap`, `nikto`, `nuclei`, `ffuf`, `gobuster`, etc.).
- **Firewall / Network Flows (`firewall.py`)**: `[UFW BLOCK]`, `[UFW AUDIT]`, iptables, and key-value flow logs (`SRC`, `DST`, `PROTO`, `SPT`, `DPT`) with suspicious C2 port detection.
- **Structured JSON / NDJSON (`json_events.py`)**: AWS CloudTrail (`AttachUserPolicy`, `StopLogging`, `ConsoleLogin`), Windows/Sysmon endpoint JSON (`CommandLine`, `EventID`, `Image`), and generic JSON logs.
- **Automatic IOC Extraction (`ioc_extractor.py`)**: Extracts and deduplicates public IPv4s, domains, URLs, MD5/SHA1/SHA256 hashes, emails, and CVEs while filtering internal RFC1918/loopback ranges (`is_internal_ip`).

### 2. Sigma-Style YAML Detection & Correlation Engine (`src/soc_auto/detection/`)
- **Stateless Signature Rules**: Operators `eq`, `contains`, `regex`, `in`, `startswith`, `endswith`, `cidr`, `gt`, `gte`, `lt`, `lte`, plus `any_of` and false-positive `exclude` clauses.
- **Stateful Sliding-Window Correlation**:
  - `threshold`: e.g. `SOC-AUTH-001` (5+ failed SSH logins from same IP within 120s).
  - `distinct_count`: e.g. `SOC-NET-001` (8+ distinct destination ports probed within 60s).
  - `sequence`: e.g. `SOC-AUTH-002` (3+ failed SSH logins followed by successful login from the same IP within 5 minutes).
- **MITRE ATT&CK Mapping & Alert Deduplication**: Fingerprints bursts and merges event counts cleanly.

### 3. Threat Intelligence Enrichment (`src/soc_auto/enrichment/`)
- **Local Threat Feed & Allowlist (`config/threat_feeds.yml`)**: Checked first with zero network latency.
- **External Providers**: Concurrent async lookups for **VirusTotal v3** (`VT_API_KEY`), **AbuseIPDB v2** (`ABUSEIPDB_API_KEY`), and **AlienVault OTX** (`OTX_API_KEY`).
- **Offline Heuristic Fallback & SQLite TTL Cache**: Works 100% offline (`--offline` or when API keys are omitted) with automatic score-boosting on alerts.

### 4. YAML-Driven SOAR Playbooks (`src/soc_auto/playbooks/`)
- Declarative triggers (`rule_ids`, `severities`, `mitre_tactics`, `tags`, `min_risk_score`) and conditional steps (`when: risk_score >= 75`, `when: severity in [high, critical]`, `when: has_malicious_ioc == true`).
- Built-in action adapters: `enrich_iocs`, `create_case`, `block_ip` (with RFC1918 & allowlist safeguards), `disable_user`, `quarantine_host`, `send_alert`, `run_webhook`.

### 5. Case Management, Alerting & Live Web Dashboard
- **SQLite WAL Persistence (`src/soc_auto/storage/database.py`)**: Stores events, deduplicated alerts, incident cases (`open`, `investigating`, `contained`, `resolved`, `false_positive`) with analyst notes, playbook runs, IOC cache, blocklist, and audit history.
- **Alerting (`src/soc_auto/alerting/notifiers.py`)**: Slack Block Kit, Discord Embeds, generic JSON webhooks, SMTP email, and local JSONL audit sink (`data/dispatched_alerts.jsonl`).
- **Real-Time Web Dashboard (`src/soc_auto/api/`)**: Embedded dark-mode SPA with automatic refresh, an API event stream, interactive case drawer, IOC lookup, log ingestor, and OpenAPI 3.1 Swagger UI at `/docs`.

---

## Project Structure

```text
SOC-Automation-Tool/
├── config/
│   └── threat_feeds.yml         # Local IOC allowlists & malicious threat feeds
├── playbooks/
│   ├── 01_bruteforce_containment.yml
│   ├── 02_c2_ioc_block_and_escalate.yml
│   ├── 03_web_attack_response.yml
│   └── 04_endpoint_cloud_critical_triage.yml
├── rules/
│   ├── 01_ssh_bruteforce.yml
│   ├── 02_ssh_compromise_after_fail.yml
│   ├── 03_sudo_priv_esc.yml
│   ├── 04_web_sqli_xss_lfi.yml
│   ├── 05_web_scanner_burst.yml
│   ├── 06_port_scan_network.yml
│   ├── 07_outbound_c2_beaconing.yml
│   ├── 08_powershell_encoded_execution.yml
│   └── 09_cloud_iam_escalation.yml
├── samples/
│   ├── mixed_attack.log         # Multi-vector Linux/Web/Firewall sample logs
│   └── cloud_endpoint.jsonl     # Endpoint PowerShell + AWS CloudTrail samples
├── src/soc_auto/
│   ├── alerting/                # Slack, Discord, Webhook, SMTP, JSONL dispatchers
│   ├── api/                     # Starlette ASGI REST API, SSE stream & Web UI
│   ├── detection/               # YAML rule loader & stateful correlation engine
│   ├── enrichment/              # Local feeds, VT/AbuseIPDB/OTX & TTL cache
│   ├── parsers/                 # Syslog, Web, Firewall, JSON/CloudTrail & IOCs
│   ├── playbooks/               # YAML SOAR engine & containment action adapters
│   ├── storage/                 # SQLite WAL database & case management
│   ├── cli.py                   # Rich CLI & Live Watch TUI
│   ├── config.py                # Environment & .env configuration
│   ├── demo.py                  # Multi-stage attack simulation generator
│   ├── models.py                # Core domain dataclasses
│   └── pipeline.py              # End-to-end orchestration & Markdown reporting
├── tests/                       # Pytest unit & integration suite
├── .env.example
├── pyproject.toml
└── requirements.txt
```

---

## Quickstart

### 1. Setup Virtual Environment & Install Dependencies
```bash
git clone https://github.com/Anany-De/SOC-Automation-Tool.git
cd SOC-Automation-Tool

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
*(Optional: copy `.env.example` to `.env` to add VirusTotal / AbuseIPDB / OTX / Slack / Discord / SMTP credentials.)*

### 2. Run the Multi-Stage Attack Simulation (`demo`)
```bash
PYTHONPATH=src python -m soc_auto demo --offline --report reports/demo_report.md
```
This simulates SSH brute force -> account compromise -> sudo persistence -> SQLi & scanner burst -> port scan -> C2 beaconing -> encoded PowerShell -> AWS CloudTrail IAM escalation, executes SOAR playbooks, and writes a Markdown incident report.

### 3. Scan Sample or Production Logs
```bash
PYTHONPATH=src python -m soc_auto scan samples/ --report reports/scan_report.md
```

### 4. Launch the Real-Time Web Dashboard & API
```bash
PYTHONPATH=src python -m soc_auto serve --host 127.0.0.1 --port 8080
```
- **Web Dashboard:** `http://127.0.0.1:8080/`
- **Swagger / OpenAPI Docs:** `http://127.0.0.1:8080/docs`

---

## Portfolio demo

From the project directory, run `soc-auto portfolio` and open
`http://127.0.0.1:8080/`. It runs the real Python detection and playbook
pipeline on built-in synthetic telemetry. Each start creates an in-memory
database and temporary output files. The dashboard allows reading alerts,
incident evidence, rules and playbook runs. Start under **Incident Cases** to
see linked alerts and triage steps. Use this mode for portfolio showcases and
the authenticated `serve` mode for actual SOC data.

### Live workspace for visitor-supplied logs

Run `soc-auto workspace` and open `http://127.0.0.1:8080/`. For remote
visitors, route the loopback listener through HTTPS. Every browser starts
empty and gets a separate in-memory database, with offline enrichment and
dry-run playbooks. Visitors enter their own logs under **IOC Enrich & Log Ingest**.
The server accepts up to 128 KiB per request and 16 ingests per workspace,
with up to 16 active workspaces. Use **Clear workspace** to remove the session
immediately. Idle sessions expire after 30 minutes and all sessions end on
server shutdown. Use the authenticated server for private production telemetry.

### Free GitHub Pages hosting

The `docs/` folder contains an interactive, read-only portfolio snapshot
generated by the synthetic SOC pipeline. In the public repository, select
**Settings → Pages → Deploy from a branch → main → /docs**, then save.
GitHub Pages hosts the snapshot and its case details as static files. To
refresh the snapshot, run `python scripts/export_portfolio.py` from the
project root with AegisSOC installed, then commit the regenerated files.

For private live automation without renting a server, run the Python backend
on a computer you already own and keep it online. Connect that host and your
client devices through your Tailscale Personal network.

## Run with live logs

Install the project with `python -m pip install .` from the project directory. Start the
server on the machine that can read the logs. Repeat `--watch` for multiple sources.

```sh
soc-auto serve --watch /path/to/auth.log --watch /path/to/telemetry.jsonl
```

Open `http://127.0.0.1:8080/` on the same device. The dashboard refreshes every three
seconds. The collector reads newline-delimited records and follows renamed and
recreated log files. Use `--from-start` to replay existing lines. File offsets
and correlation windows are held in memory. A restart starts at the end of each
existing file by default. For remote sources that already buffer logs, send JSON
such as `{"logs":["first log line","second log line"]}` to `POST /api/v1/ingest`.
The API accepts up to 2 MiB per request. Use the documented parser formats for
the individual log lines.

For access from phones or laptops away from the host, run the backend on an
always-on machine and make it reachable through a private VPN or an HTTPS reverse
proxy. Generate a token with `python -c "import secrets; print(secrets.token_urlsafe(32))"`
and set `SOC_API_TOKEN` in `.env`. A reverse proxy on the same host can connect to
the default loopback bind. For a private network interface, use `--host <private-ip>`.
Open the server URL in the phone or desktop browser. Where the browser offers
installation or Add to Home Screen, the dashboard can open in its own window.
It requires a connection to the backend. On Android, a local collector can only
read sources accessible to the app process. Forward other log sources from
systems that can read them.

### Always-on Linux host with a private HTTPS URL

Install Python 3.11+ with venv support and [Tailscale](https://tailscale.com/docs/install/linux)
on a Linux machine that uses systemd. Run these commands on that host, from
a copy of this project's source tree.

```sh
sudo install -d -m 0755 /opt/aegissoc
sudo cp -r src rules playbooks config pyproject.toml README.md /opt/aegissoc/
sudo python3 -m venv /opt/aegissoc/.venv
sudo /opt/aegissoc/.venv/bin/python -m pip install /opt/aegissoc
sudo install -d -m 0700 /etc/aegissoc
sudo install -m 0600 deploy/aegissoc.env.example /etc/aegissoc/aegissoc.env
sudoedit /etc/aegissoc/aegissoc.env
```

Use the environment template for a new installation and preserve your
`/etc/aegissoc/aegissoc.env` on upgrades. Set `SOC_API_TOKEN` to a value
generated with `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`.
For local log collection, set a JSON array inside single quotes, for example
`SOC_WATCH_PATHS='["/var/log/aegissoc/auth.log","/var/log/aegissoc/endpoint.jsonl"]'`.
Grant the service read access to the selected log directory and rotated files
through a dedicated group in a systemd drop-in (`SupplementaryGroups=`).
Other collectors can forward events to `POST /api/v1/ingest` over the same
private URL using the API token.

```sh
sudo install -m 0644 deploy/aegissoc.service /etc/systemd/system/aegissoc.service
sudo systemctl daemon-reload
sudo systemctl enable --now aegissoc
curl --fail http://127.0.0.1:8080/api/v1/health
```

Connect the host to your tailnet and publish its loopback service privately.
If prompted, enable HTTPS certificates for the tailnet.

```sh
sudo tailscale up
sudo tailscale serve --bg http://127.0.0.1:8080
tailscale serve status
```

Open the HTTPS URL from `tailscale serve status` in a browser on any Windows,
macOS, Linux, Android or iOS device connected to the tailnet and allowed by
its access policy. Enter the AegisSOC token when prompted. Test the same link
from a phone on cellular data to confirm remote access. The application server
runs on the host and the client needs only its Tailscale connection and browser.

The service starts after reboot, with state under `/var/lib/aegissoc`. After a
configuration change run `sudo systemctl restart aegissoc`. If the health
check fails, inspect `sudo journalctl -u aegissoc -n 50` on the host.

### Private VPN access from an Android host

1. Install [Tailscale for Android](https://tailscale.com/docs/install/android)
   on the host. Connect it and sign each client device into the same tailnet.
2. Copy the host phone's Tailscale IPv4 address from the Tailscale app.
3. Start AegisSOC with the address you copied. Generate the token once per
   shell session and keep it private.

   ```sh
   export SOC_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
   printf 'Dashboard access token: %s\n' "$SOC_API_TOKEN"
   soc-auto serve --android-tailscale-ip 100.101.102.103
   ```

   Replace `100.101.102.103` with your phone's address. Add
   `--watch /path/to/your.log` for each readable live log on the host.
4. Open `http://100.101.102.103:8080/` on another device on the tailnet, using
   the actual host IP, then enter the token. Test from cellular data to verify
   access away from your Wi-Fi.

The Android Tailscale app forwards incoming TCP connections to the local
listener. In this mode AegisSOC binds to `127.0.0.1` and requires the token
for SOC data and actions. Keep the host phone, Tailscale and AegisSOC running
for remote access. Your tailnet policy must allow client access to TCP 8080.
If the connection fails, check local `/api/v1/health` on the host, then check
both devices are connected and the client can reach the host over Tailscale.

### Container deployment

```sh
docker build -t aegissoc .
docker run -d --name aegissoc --restart unless-stopped \
  --env-file .env -p 127.0.0.1:8080:8080 \
  -v aegissoc-data:/app/data \
  -v /absolute/path/to/logs:/logs:ro \
  aegissoc --watch /logs/auth.log
```

Set `SOC_API_TOKEN` before starting the container and grant UID 10001 read access
to the mounted logs. Mount the log directory so the same mount includes files
created during rotation. Keep one application instance per SQLite data volume.

### Connect live containment

Set `SOC_CONTAINMENT_WEBHOOK_URL` to your HTTPS gateway and set
`SOC_CONTAINMENT_WEBHOOK_TOKEN` if the gateway requires a bearer token. The
gateway receives a JSON POST containing `action`, `target`, `alert_id` and
`incident_id`. The supported actions are `block_ip`, `disable_user` and
`quarantine_host`. Implement the gateway with your firewall, identity provider
or endpoint management API and ensure repeated requests for the same desired
state are safe. Return a 2xx response with `{"applied":true}` after the action
is applied. A failed or unconfirmed action is recorded in the playbook run.
The local IP list tracks requests, and protection status comes from the
connector's result. Set `SOC_DRY_RUN=false` to enable live playbooks when your
gateway is ready. The API cannot override a server set to dry run. Demo runs
use dry-run playbooks and store demo telemetry in the selected database.

## CLI Reference

Run via `PYTHONPATH=src python -m soc_auto <command>` (or `soc-auto <command>` if installed as a package):

| Command | Description |
|---|---|
| `demo [--offline] [--report PATH] [--json]` | Run multi-stage attack simulation end-to-end |
| `scan <path> [--no-enrich] [--no-playbooks] [--execute] [--report PATH]` | Parse, correlate, enrich, and respond to a log file or directory |
| `watch <file> [--from-start] [--interval 1.0] [--execute]` | Real-time `tail -f` log monitoring with Rich Live TUI |
| `enrich <ioc> [--type ip\|domain\|url\|md5\|sha1\|sha256] [--json]` | Enrich a single IOC via local feeds / external TI providers |
| `incidents list [--status STATUS]` | List incident cases |
| `incidents show <incident_id>` | Inspect full incident JSON & linked alert IDs |
| `incidents update <incident_id> [--status ...] [--assignee ...] [--note "..."]` | Update case status, assignee, or append analyst note |
| `incidents export [--output reports/soc_report.md]` | Export Markdown incident report |
| `rules list \| validate` | List or validate YAML detection rules |
| `playbooks list` | List configured SOAR playbooks |
| `playbooks run <playbook_id> --alert-id <alert_id> [--execute]` | Manually trigger a playbook on a specific alert |
| `serve [--host 127.0.0.1] [--port 8080] [--require-token] [--watch FILE] [--from-start]` | Start the ASGI Web Dashboard and REST API |

---

## REST API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Real-time dark-mode SOC Operations Web Dashboard |
| `GET` | `/docs` | Interactive Swagger UI (`/openapi.json` for OpenAPI 3.1 spec) |
| `GET` | `/api/v1/health` | Service status, version, dry-run mode, rule/playbook counts |
| `GET` | `/api/v1/stats` | Executive metrics, severity counts, MITRE breakdown, top IPs |
| `POST` | `/api/v1/ingest` | Ingest raw log text (`{"logs": "...", "enrich": true}`) |
| `POST` | `/api/v1/demo` | Trigger built-in attack simulation |
| `GET` | `/api/v1/events` | List normalized security events |
| `GET` | `/api/v1/alerts` | List alerts (filterable by `?severity=`) |
| `GET` | `/api/v1/incidents` | List incident cases (filterable by `?status=`) |
| `GET` | `/api/v1/incidents/{incident_id}` | Get incident details and linked alerts |
| `PATCH` | `/api/v1/incidents/{incident_id}` | Update status, assignee, or add analyst note |
| `POST` | `/api/v1/enrich` | Enrich an IOC (`{"ioc": "185.220.101.42"}`) |
| `GET` | `/api/v1/rules` | List loaded YAML detection rules |
| `GET` | `/api/v1/playbooks` | List SOAR playbooks and execution history |
| `POST` | `/api/v1/playbooks/{playbook_id}/run` | Execute playbook against `{"alert_id": "..."}` |
| `GET` | `/api/v1/blocklist` | List IP block requests |
| `GET` | `/api/v1/audit` | List immutable SOC audit trail |
| `GET` | `/api/v1/stream` | Server-Sent Events (SSE) real-time update stream |

> With `SOC_API_TOKEN` set, all versioned SOC endpoints except the health check require `Authorization: Bearer <token>`. Enter the same token in the dashboard or the Swagger UI.

---

## Authoring Custom Rules & Playbooks

### Custom Detection Rule (`rules/custom_rule.yml`)
```yaml
id: SOC-CUSTOM-001
title: Sensitive File Probe Detected
description: Detects probing for .env or private keys over HTTP.
severity: high
mitre:
  tactic: Reconnaissance
  technique: T1595
tags: [web, recon]
detection:
  match:
    source_type: web_access
    url__regex: "(\\.env|id_rsa|\\.git/config)"
```

### Custom SOAR Playbook (`playbooks/custom_playbook.yml`)
```yaml
id: PB-CUSTOM-001
name: High-Risk Web Probe Containment
enabled: true
triggers:
  rule_ids: [SOC-CUSTOM-001]
steps:
  - name: enrich
    action: enrich_iocs
  - name: open_case
    action: create_case
    params:
      assignee: appsec-soc
  - name: block_ip
    action: block_ip
    when: risk_score >= 70
  - name: notify
    action: send_alert
```

---

## Running Tests

```bash
.venv/bin/pytest -v
```

---

## License

MIT License — built for defensive security operations, threat hunting, and SOC automation workflows.

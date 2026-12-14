# Mini SIEM

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://mini-siem-soc-dashboard-qxf8jzcuf2yqc6g59sqwle.streamlit.app/)

**[Open the Live Demo](https://mini-siem-soc-dashboard-qxf8jzcuf2yqc6g59sqwle.streamlit.app/)** to explore the dashboard with synthetic authentication data.

Mini SIEM is a Python security monitoring project that turns authentication logs into searchable events and evidence-linked alerts. It brings log parsing, event normalization, time-window detection, and analyst review into one Streamlit dashboard.

The project demonstrates how a small SOC workflow can handle malformed input, resume Windows collection after a restart, and keep real endpoint data separate from a public portfolio demo.

## Key features

- Import CSV and JSON Lines logs, normalize timestamps to UTC, validate IP addresses, and report rejected records by line number.
- Detect brute force, password spraying, and a suspicious successful login. Inspect the original supporting events from each alert.
- Review event and alert totals, failed logins, unique source IPs, hourly and daily activity, alert severity, and top source IPs associated with alerts.
- Collect Windows Security events manually or with a foreground monitor. The monitor pages through retained events, saves checkpoints in SQLite, and reports its status through a heartbeat.
- Run a synthetic public demo from bundled fixtures in an in-memory SQLite database. The public entry point disables uploads and access to local Windows data.

## Technology stack

| Technology | Role |
|---|---|
| Python | Validation, normalization, detection, collection, and tests |
| Streamlit | Dashboard, navigation, and automatic refresh for the local Windows view |
| Plotly | Interactive activity and severity charts |
| SQLite | Event storage, alert evidence, import deduplication, and Windows checkpoints |
| Windows PowerShell | Local Security log queries through `Get-WinEvent` |
| `unittest` and Streamlit AppTest | Rule, storage, collector, and dashboard regression tests |

## System architecture

```mermaid
flowchart LR
    subgraph Local["Local workstation"]
        Files["CSV and JSON Lines uploads"] --> Import["Validate and normalize"]
        Import --> DemoDB[("Local Demo SQLite")]
        SecurityLog["Windows Security log"] --> Collector["PowerShell collector or foreground monitor"]
        Collector --> XML["Parse XML and normalize"]
        XML --> WinDB[("Local Windows SQLite")]
        DemoDB --> DemoRules["Detection engine for demo events"]
        WinDB --> WinRules["Detection engine for Windows events"]
        DemoRules -->|"Alerts and evidence links"| DemoDB
        WinRules -->|"Alerts and evidence links"| WinDB
        LocalUI["Loopback Streamlit dashboard"]
        DemoDB --> LocalUI
        WinDB --> LocalUI
    end
    subgraph Public["Public synthetic demo"]
        Fixtures["Bundled synthetic logs"] --> PublicApp["Public Streamlit entry point"]
        PublicApp --> MemDB[("In-memory SQLite")]
        MemDB --> PublicRules["Detection engine"]
        PublicRules -->|"Alerts and evidence links"| MemDB
        MemDB --> PublicUI["Public Streamlit dashboard"]
    end
```

## Ingestion and detection workflow

1. The file reader validates CSV or JSON Lines records. A normalized event contains a timestamp, source, event type, username, source IP, hostname, and outcome. Username, source IP, and hostname may be absent.
2. The Windows collector reads XML for Security events `4624` and `4625`. It preserves Windows event ID, record ID, logon type, and account metadata alongside the normalized event.
3. SQLite stores accepted events. Reimporting an identical file skips duplicate inserts. Windows collection uses a record identity that includes the computer, channel, record ID, and original event timestamp. The monitor saves each page and its checkpoint together.
4. The detection engine evaluates event timestamps in UTC and links findings to supporting events. The Windows scan skips records with missing usernames or source IPs and accounts flagged as system identities. It groups eligible Windows usernames case-insensitively within their domains.
5. The dashboard reads KPIs, activity, and alerts from the selected data source. The **Alerts** view opens the evidence for a finding, and **Event Explorer** searches recorded events.

### Detection rules

| Rule | Default threshold | Severity |
|---|---|---|
| Brute force | At least 5 failed logins for the same account and source IP within 5 minutes | Medium |
| Password spraying | Failed logins against at least 10 distinct accounts from one source IP within 10 minutes | Medium |
| Suspicious successful login | A successful login for the same account and source IP after a qualifying failure sequence and within 10 minutes | High |

The rules use inclusive time-window limits. A suspicious success must occur strictly after the qualifying failure timestamp. Overlapping windows that share the previous finding's trigger are suppressed for brute force and spraying. SQLite deduplicates alerts when a scan is replayed. Default settings are in [config/detection.py](config/detection.py).

## Project structure

```text
Mini SIEM/
├── app.py                       Local dashboard entry point
├── .streamlit/config.toml       Theme and loopback server defaults
├── config/detection.py          Rule thresholds and time windows
├── core/events.py               Security event model and normalization
├── detection/engine.py          Authentication rules and alert evidence
├── ingestion/
│   ├── logs.py                  CSV and JSON Lines ingestion
│   ├── windows_events.py        One-time Windows Security collection
│   └── windows_monitor.py       Foreground polling and checkpoints
├── storage/
│   ├── sqlite.py                Events, alerts, and evidence
│   └── windows.py               Windows-specific queries and eligibility
├── ui/                          Streamlit views, Plotly charts, and SOC theme
├── sample_data/                 Bundled synthetic logs
├── docs/screenshots/            Synthetic dashboard screenshots
├── tests/                       Regression tests and synthetic Windows XML
├── deploy/
│   ├── streamlit_app.py          Synthetic-only Community Cloud entry point
│   └── .streamlit/config.toml    Cloud server override
└── requirements.txt             Tested direct Python dependencies
```

## Run locally on Windows

Open PowerShell in the project folder. Use the existing `.ven` environment. On a fresh checkout where it is absent, create it with `py -3.14 -m venv .ven`. Skip installation if the pinned dependencies are already installed.

```powershell
.\.ven\Scripts\python.exe -m pip install -r requirements.txt
.\.ven\Scripts\python.exe -B -m streamlit run app.py --server.address 127.0.0.1
```

Open `http://127.0.0.1:8501`. **Demo Data** is selected by default. The local demo uses `siem.sqlite` in the project folder unless `MINI_SIEM_DB` points to another local demo database.

### Collect and monitor Windows events

Start the monitor in its own PowerShell window under an account that already has access to the Windows Security log. The default interval is 30 seconds and the default page size is 250 records.

```powershell
.\.ven\Scripts\python.exe -B -m ingestion.windows_monitor --interval 30 --page-size 250
```

Press **Ctrl+C** in the collector window to stop the monitor. For a one-time snapshot, run this command instead.

```powershell
.\.ven\Scripts\python.exe -B -m ingestion.windows_events --limit 50
```

Start the dashboard in a separate, non-administrator PowerShell session and select **Local Windows Data** in the sidebar.

```powershell
$env:MINI_SIEM_ENABLE_LOCAL_WINDOWS_DATA = "1"
.\.ven\Scripts\python.exe -B -m streamlit run app.py --server.address 127.0.0.1
```

The Windows view refreshes every five seconds and shows the collector status, poll interval, and last successful collection. Event Explorer includes Windows event ID, record ID, and logon type. The collector writes to `%LOCALAPPDATA%\MiniSIEM\windows_security.sqlite`.

## Try the synthetic demo

To exercise the upload workflow, start the local dashboard, select **Demo Data → Ingestion**, upload [attack_simulation.csv](sample_data/attack_simulation.csv), and select **Import and scan**. With an empty demo database, this file yields **20 accepted events**, **0 rejected records**, and **3 alerts** covering the three rules. Event totals may be higher when the database already contains other imports.

To preview the public version locally, run its entry point on loopback. It automatically loads the three bundled sample files.

```powershell
.\.ven\Scripts\python.exe -B -m streamlit run deploy/streamlit_app.py --server.address 127.0.0.1
```

### Dashboard screenshots

These screenshots were captured from a disposable local session seeded with the bundled synthetic logs. The Ingestion view shows a local upload, which is disabled in the hosted demo.

#### Security overview

[![Security overview with authentication activity, threat severity, and alert summaries](docs/screenshots/overview.png)](docs/screenshots/overview.png)

#### Alert investigation

[![Alert queue and linked evidence for a suspicious successful login](docs/screenshots/alerts.png)](docs/screenshots/alerts.png)

#### Event Explorer

[![Event Explorer filtered to a fictional account](docs/screenshots/event-explorer.png)](docs/screenshots/event-explorer.png)

#### Ingestion

[![Local log importer showing the accepted synthetic records](docs/screenshots/ingestion.png)](docs/screenshots/ingestion.png)

## Streamlit Community Cloud

The [Mini SIEM Live Demo](https://mini-siem-soc-dashboard-qxf8jzcuf2yqc6g59sqwle.streamlit.app/) is hosted on Streamlit Community Cloud.

Use `deploy/streamlit_app.py` as the main file path and select **Python 3.14** in Advanced settings to match the local verification runtime. The root [requirements.txt](requirements.txt) pins the tested Streamlit and Plotly versions. SQLite and the other application imports are provided by Python, and the public app has no PowerShell dependency or required secrets.

The deployment entry point forces synthetic-only mode independently of environment variables. It reads three explicitly named bundled fixtures into an in-memory database. File uploads and the Local Windows Data view are disabled. The deployment-specific [Streamlit configuration](deploy/.streamlit/config.toml) supplies the Cloud server bind, while the [root configuration](.streamlit/config.toml) keeps local launches on loopback. See [Community Cloud file organization](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/file-organization), [configuration precedence](https://docs.streamlit.io/deploy/streamlit-community-cloud/status#repository-file-structure), and [deployment settings](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy).

Review the files staged for publication and include source code, the bundled synthetic fixtures, and project configuration. Keep local databases, exports, credentials, and screenshots containing real records out of the repository. Streamlit AppTest covers the synthetic-only deployment entry point.

## Testing and verification

```powershell
.\.ven\Scripts\python.exe -B -m unittest discover -s tests -v
.\.ven\Scripts\python.exe -B -m pip check
```

- **58 tests passed, 0 failed** in the local Windows environment. The suite covers detection thresholds, alert replay, concurrent SQLite writes, Windows checkpoint recovery, heartbeat and database error states, dashboard workflows, and the synthetic-only Cloud entry point.
- **Browser walkthrough** — Chrome exercised all four pages at desktop and mobile widths, plus file upload and replay, chart intervals, alert filters and evidence, and event search. A synthetic Windows status change appeared on the next scheduled dashboard refresh.
- **Synthetic end-to-end result** — 20 events imported and 3 expected alerts generated. The test fixtures use fictional identities and documentation IP addresses.
- **Windows collector coverage** — Synthetic event XML and mocked queries exercise parsing, pagination, permission errors, and recovery. This documentation pass did not verify a live Security log query.
- **Database and dependency checks** — Both existing databases passed read-only SQLite integrity and foreign-key checks. The pinned requirements passed the local pip check and installation dry run.

## Security and privacy

- Keep real Windows monitoring local. Run the dashboard without administrator privileges. The collector uses the current account's permissions, and the project registers no startup task.
- Local Windows SQLite files contain sensitive usernames, hostnames, IP addresses, and account metadata in plaintext. Treat them as private, including copies and screenshots.
- The default local bind is loopback. Use the dedicated synthetic entry point for shared or public access, including behind a reverse proxy.
- Git ignore rules protect common local artifacts from accidental staging. Review tracked files and repository history separately because ignore rules do not remove files already tracked.

## Known limitations

- Collection covers Windows Security events `4624` and `4625`. Windows audit policy, permissions, and log retention determine availability.
- Events cleared or overwritten before collection cannot be recovered. An invalid Windows record can pause its page until a later retry can proceed.
- Windows detection replays eligible stored history when new records arrive. Long retention periods can increase processing and memory costs.
- The dashboard is a single-workstation project with local SQLite persistence. It provides no built-in multi-user authentication or case management.

## Future improvements

- Add incremental detection and measurable limits for long-running event retention.
- Add retention controls and protected backup or export options for the local Windows database.
- Expand coverage to other Windows event types and log sources with clear detection rationale.
- Add analyst triage notes and rule tuning for known service accounts and expected authentication patterns.

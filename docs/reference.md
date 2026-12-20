# Reference

## Supported log types
Dashboards are grouped into **Web**, **Firewalls**, **WAF**, **Systems** and **General**; each group gets a layout suited to the question it answers — response times for web logs, what got blocked and where it came from for firewalls, what the policy *let through* for the WAF, and who tried to get in — and who did — for servers.

| Log source | Format | Dashboard highlights |
|---|---|---|
| **Apache HTTPD** | Common / Combined | Requests, status codes, top URLs & client IPs |
| **Nginx** | Combined access log | Requests, status codes, top URLs & client IPs |
| **Caddy** | JSON access log | The above **plus** avg & p95 request duration |
| **HAProxy** | `option httplog` | The above **plus** top backends/servers and avg & p95 duration |
| **Traefik** | JSON access log | The above **plus** top routers/services and **avg & p95 request duration** |
| **Cisco ASA** | ASA syslog message IDs | Deny rate, allow/deny split, top sources/destinations/ports, top access-lists |
| **Palo Alto** | PAN-OS TRAFFIC log | The above **plus** top applications (App-ID) and security rules |
| **UniFi Gateway** | Firewall-rule log + IDS/IPS threats (CEF) | The Cisco ASA view **plus** top rules & IPS signatures, chains & detections (`WAN_LOCAL`, `DMZ_LAN`, Threat Detected) and applications; a **Threats** tab with risk, blocked vs detected only, incoming vs **outgoing**, signatures, remote addresses and local hosts |
| **EasyWAF** | logfmt event log (0.9.0+) | Verdicts stacked over time, **Served anyway** (would block / challenge), per-appliance split, top rules fired, top clients |
| **Linux** | syslog (BSD or RFC 5424), every line | Failed logins, attacking IPs, usernames tried, failed-login map, **recent successful logins**, sudo/su (with refusals), account changes, busiest servers and programs |
| **Windows** | Event log via NXLog (JSON or plain) or Snare | Failed logons with reasons, attacking IPs, accounts tried, failed-logon map, lockouts, **recent logons by people** with logon type, account and group changes, cleared logs and new services, admin and explicit-credential logons, new processes, busiest computers, channels and event IDs |
| **General logs** | anything, unparsed | Lines over time, top senders/hostnames/tags, full-text search, raw lines |

!!! tip "Adding more types is by design"
    A new log type is a self-contained module (parser + storage + dashboard), and it brings its own navigation entry with it. Apache and Nginx share the combined-format engine; Caddy, HAProxy and Traefik share the renderer for logs that carry a request duration, each declaring its own routing dimensions — routers/services for Traefik, backends/servers for HAProxy.

## Architecture

```mermaid
graph TD
    A["Log sources: web servers, firewalls, EasyWAF, Linux and Windows machines, anything else"] -->|"syslog UDP/TCP :514"| B["EasyLog ingest engine (Rust / Axum)"]
    B -->|"route by source IP"| C{"Log type"}
    C -->|"apache · nginx"| D["Combined-format parser"]
    C -->|"caddy · traefik · haproxy"| E["Access-log parsers"]
    C -->|"cisco_asa · panos · unifi"| F["Firewall parsers"]
    C -->|"easywaf"| W["logfmt parser"]
    C -->|"linux"| L["sshd · sudo · su · PAM · account parser"]
    C -->|"windows"| X["NXLog / Snare event-log parser"]
    C -->|"syslog"| R["General: raw lines"]
    D --> G[("DuckDB (columnar store)")]
    E --> G
    F --> G
    W --> G
    L --> G
    X --> G
    R --> G
    G -->|"live SQL aggregations"| H["Per-type dashboards · Web UI :3000"]
```

Incoming syslog messages are routed to a parser by the **sending host's IP**, which you map to a log type in the web UI. Parsed events are stored as rows — the source of truth — and every dashboard is a live SQL query over them, so you can always drill down to the underlying requests.

## Features

*   **Syslog ingestion** over both **UDP and TCP** (RFC 3164 & RFC 5424).
*   **Pluggable log types** — each type owns its parser, storage schema, and dashboard.
*   **DuckDB storage** — parsed events stored as rows; dashboards run live analytical SQL, so new views never need a re-ingest.
*   **A dashboard per log type** — KPI cards, a requests timeline, status-code breakdowns, and top-N tables, with **click-to-filter drill-down** and a **time-range selector** (hour / 24h / week / month / year).
*   **IP geolocation, fully offline** — every client IP is resolved to a country at ingest, driving a Countries KPI, a Top-countries panel, and a **shaded world map** you can click to filter. The country database is bundled in the binary; no lookups leave the machine.
*   **Overview home page** — cross-type KPIs (total logs, logs/min, countries), a world map across all log types, and pie charts by source, type, and country.
*   **Users and roles** — Admin and Viewer accounts, the first admin created on first run; the web UI is behind sign-in, with expiring sessions, form protection and blocking of repeated wrong passwords. Syslog ingestion stays open. See [Users and sign-in](users.md).
*   **Single self-contained binary** — templates and assets are compiled in; nothing to install alongside it. Light/dark theme, fully offline (no CDN).
*   **First-class packaging** — `.deb` and `.rpm` for **x86_64 and arm64**, with a systemd unit.

## Why EasyLog

*   **Memory-safe core** — written in Rust on the Axum framework for speed and safety.
*   **No heavy database** — DuckDB is embedded; there's no separate server to run, yet it's built for fast aggregation over millions of rows.
*   **Operationally simple** — one binary, one config file, systemd-managed, packaged for the Debian and RHEL families on both x86_64 and arm64.

## Bundled data

*   IP geolocation by [DB-IP](https://db-ip.com) — the DB-IP Lite country database, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
*   Country boundaries from [Natural Earth](https://www.naturalearthdata.com/) (public domain).

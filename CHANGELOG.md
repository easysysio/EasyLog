# Changelog

All notable changes to EasyLog are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Updated `maxminddb`, which looks up countries, to 0.34.1
  (RUSTSEC-2026-0712). A crafted country database file could make it use
  excessive CPU and memory. Log lines can't trigger this: someone would have to
  replace the bundled database or the file set in `geo_db_path`. Country
  results are unchanged.

### Fixed

- **Screen readers can follow the pages better** (SonarCloud findings):
  - every "top N" panel has a header row, read aloud but not shown
  - every form field is linked to its label, and the sign-in fields have
    labels screen readers read
- Small script tidy-ups in the page template, and the cookie that removes the
  pre-1.0 sign-in cookie is now Secure whenever the session cookie is.
- The sign-in and setup pages no longer put the cursor in the username field
  by themselves, which could confuse screen readers.
- `tools/build-world-svg.py` (which builds the world map) now always reads
  `countries-110m.json` from the repository root and writes
  `assets/geo/world.svg`, instead of taking file paths on the command line.

### Changed

- The release workflow uses `action-gh-release` 3.1.1, which checks every
  uploaded package before the release goes live.

## [1.0.1] — 2026-12-20

The first published 1.0 release. It contains everything in 1.0.0 (users and
roles, plus the security, performance and bug fixes), which was tagged but
never published, and these two changes. The full list of 1.0 changes is in
[CHANGELOG.md](https://github.com/easysysio/EasyLog/blob/main/CHANGELOG.md).

### Fixed

- **The 1.0.0 release build failed on its tests, so 1.0.0 was never
  published.** A session's expiry time kept nanoseconds in memory but only
  microseconds in the database, so on Linux a session read back after a
  restart didn't match exactly. Signing in wasn't affected. Session times are
  now kept to whole microseconds throughout.

### Changed

- The release workflow uses `action-gh-release` 3.0.6, a maintenance release.

## [1.0.0] — 2026-12-20

### Added

- **Users and roles.** EasyLog now has more than one account, each an
  **Admin** or a **Viewer**. Viewers see every dashboard, search, raw lines
  and downloads. Only admins see and use Sources and the new **Users** page,
  and the server refuses those pages and their forms to viewers.
- **Users page (admins):** add an account with a role and a starting
  password, change a role, set a new password, disable or enable, and delete.
  - Disabling, deleting or setting someone's password signs that account out
    everywhere. A role change applies at once, even to open sessions.
  - There is always at least one enabled admin: the last one can't be
    demoted, disabled or deleted. Nobody can demote, disable or delete
    themselves.
  - Usernames are 1–64 letters, digits and `. _ - @`, and can't differ from
    an existing one only in case.
  - Every change goes to the audit log with who made it.
- **Docs:** a new *Users and sign-in* page covering roles, managing users,
  sessions, wrong-password blocking and password recovery. The README,
  installation, configuration and reference pages point to it.
- **My account:** everyone can change their own password, given the current
  one. Their other sessions are signed out. The name in the menu bar opens it.
- **Password recovery:** `sudo easylog --reset-password USERNAME`, run while
  the service is stopped, gives the account a new random password, enables it
  and signs it out everywhere. It reads `/etc/easylog/easylog.toml` when
  `EASYLOG_CONFIG` isn't set.

### Security

- **Syslog over TCP can no longer be used to stop EasyLog.** Opening a few
  hundred idle connections to the syslog port used up EasyLog's open files
  and made it exit. Now:
  - only registered sources get a connection; others are closed at once
  - at most 512 connections are open at a time
  - a connection idle for 15 minutes is closed
  - a failed connection is logged and EasyLog carries on
  - the service may open up to 65,536 files

  Refused connections are counted in the per-minute ingest summary.
- **Sign-in blocking can't be bypassed by guessing in parallel.** Each
  attempt now counts before its password is checked, and at most four
  password checks run at once.
- **Browser protections:** pages can't be shown inside another site's frame
  (clickjacking), and aren't kept in the browser's cache after signing out.
  Browsers are also told not to guess file types or send EasyLog addresses to
  other sites.
- **Confirmation prompts no longer place names inside page scripts.**
- **Real sign-in sessions.** The session cookie used to be the signed
  username with no expiry, so there was no way to end a session from the
  server. A session is now a random token that EasyLog looks up. It ends
  after 12 hours or at sign-out, and EasyLog stores only the token's hash. Sessions
  survive a restart. **Upgrading signs everyone out once.**
- **Forms are protected against cross-site requests.** Every form behind
  sign-in, including sign-out, carries a per-session token, and a submission
  without it is refused.
- **Repeated failed sign-ins are slowed and then blocked.** Each failure
  waits a second. Five failures for one account from one address, or twenty
  from one address in all, block that address for up to 15 minutes. A sign-in
  for a username that doesn't exist takes as long as a wrong password, so the
  reply doesn't reveal which accounts exist. Blocked attempts go to the audit
  log.
- **New passwords must be 8–72 characters.** Existing passwords keep
  working. bcrypt reads at most 72 bytes, so a longer password is refused
  rather than silently cut short.

### Fixed

- **A slow page no longer freezes EasyLog.** Database work used to run on the
  threads that also receive syslog and answer every request, so ten searches
  at once stalled everything for seconds. Pages now read through their own
  database connections on separate threads, and log writing never waits for
  them.
- **Search is about 2.5 times faster,** and `%` and `_` in a search are
  plain characters rather than wildcards.
- **Downloads are much faster and never repeat or skip lines.** Downloading
  500,000 lines took 37 seconds and now takes about one, because each batch
  continues from where the last one stopped.
- **A malformed time range in a link** no longer gives "internal error".
- **Source addresses are matched in standard form,** so an IPv6 address typed
  in capitals or with leading zeros now receives its logs. Existing sources
  match too.
- **Signing in no longer pauses log ingestion.** The password check, which is
  slow on purpose, used to run while holding the database lock.
- **First-run setup can't create two admins** if the form is submitted twice
  at once.

### Changed

- **New `web_bind` setting:** set it to `127.0.0.1` to keep the web UI to the
  machine itself, behind a reverse proxy. The default is unchanged.
- **Sources and Users moved to a gear menu** at the right of the menu bar, so
  administration sits apart from the dashboards. Only admins see it.
- The menu bar shows who is signed in.
- **Upgrading:** the existing account becomes an Admin and keeps its password.

## [0.12.0] — 2026-12-18

### Added

- **Windows event logs**, forwarded by NXLog or Snare (Windows can't send
  syslog itself). Three formats are understood: NXLog with JSON (every field
  exact; the recommended setup), Snare's tab-separated lines (also NXLog's
  `to_syslog_snare()`), and NXLog's plain syslog text. Every event is stored
  with its ID, channel, provider and level. Failed and successful logons,
  lockouts, account and group changes, cleared logs, new services, explicit
  credentials, special privileges and process creation are read into their
  own columns: the account, who made the change, logon type, source address
  (geolocated), workstation, process and reason. Logons by machine and
  service accounts are kept but not counted as logons.
- **Windows dashboard** (Systems → Windows): failed logons, attacking
  addresses, lockouts, logons by people and changes at a glance; every event
  over time, stacked by kind; recent logons with their logon type (console,
  network, Remote Desktop) and address; who is attacking, with the accounts
  tried, why Windows refused them and a map; account, group and service
  changes and cleared logs, with who made them; admin logons, explicit
  credentials and new processes; and the busiest computers, channels and
  event IDs. Every panel filters, plus raw view, search and download like the
  other dashboards.
- **Windows setup in the docs** (Sending logs → Windows): a ready-to-paste
  `nxlog.conf`, the Snare destination settings, and the `auditpol` commands
  for the events the dashboard reads.

## [0.11.8] — 2026-12-09

### Security

- **A crafted Caddy log line could crash EasyLog.** The Caddy parser reads the
  `ts` field as a generic JSON value, and serde_json before 1.0.157 let a
  specially built value nest deep enough to overflow the stack
  (RUSTSEC-2026-0650), which aborts the whole process. It needs a line that
  EasyLog accepts from a host registered as a Caddy source. Updated serde_json
  to 1.0.157, which also fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0659 (code
  paths EasyLog doesn't use), and added a regression test with the attack
  line.
- Replaced yanked releases: `serde`, `serde_core` and `serde_derive` 1.0.230,
  `pin-project-lite` 0.2.19.
- **Syslog over TCP no longer buffers lines of any length.** A connection held
  each line in memory until its newline, so one sender could make EasyLog use
  as much memory as it liked. Lines over 64 KiB (the most a UDP message can
  carry) are now dropped and counted as "too long" in the ingest summary, and
  the connection carries on with the next line. A line with invalid UTF-8 is
  now kept with the bad bytes replaced, as on UDP, instead of closing the
  connection.

## [0.11.7] — 2026-12-01

### Changed

- Updated the pinned GitHub Actions: `checkout` 7.0.1, `upload-artifact`
  7.0.2, `download-artifact` 8.0.2 and `action-gh-release` 3.0.4. All four now
  run on Node 24, and a release stops if a package it downloads doesn't match
  its checksum, where it used to log a warning.

## [0.11.6] — 2026-12-01

### Security

- Updated `cookie` to 0.18.3 (RUSTSEC-2026-0594). EasyLog was not affected:
  the flaw is in private (encrypted) cookies in programs that fork, while
  EasyLog's session cookie is signed and EasyLog never forks. Existing
  sessions stay valid.

## [0.11.5] — 2026-11-18

### Security

- Dependency updates clearing `cargo audit` warnings: `rustix` 1.1.6
  (RUSTSEC-2026-0486) and the Arrow crates under DuckDB to 58.4.2
  (RUSTSEC-2026-0442). Tera's optional built-in filters, which no template
  uses, are turned off; that drops the unmaintained `chrono-tz` and
  `chrono-tz-build` (RUSTSEC-2026-0555, RUSTSEC-2026-0559) and 10 other crates.
- `chrono`'s "unmaintained" notice (RUSTSEC-2026-0543) is recorded as
  reviewed in `.cargo/audit.toml`: DuckDB's Arrow layer and the syslog parser
  require chrono, even in their latest releases, so it can't be removed yet.

### Added

- CI checks (`.github/workflows/checks.yml`): `cargo clippy` with warnings as
  errors, `cargo test` and `cargo audit`, on every push to `main`, on pull
  requests and weekly. The release workflow runs them first and builds no
  packages unless all three pass.

## [0.11.4] — 2026-11-08

### Security

- Release pipeline hardening: every GitHub Action is pinned to a full commit
  SHA, the workflow token is read-only except in the job that publishes the
  release, and the GeoIP database download refuses plain-HTTP redirects.
  Dependabot now proposes updates to the pinned actions weekly.
- The session cookie is marked `Secure` when EasyLog sits behind an HTTPS
  reverse proxy that sends `X-Forwarded-Proto: https`, so the browser never
  sends it over plain HTTP. A new `secure_cookies` setting forces the flag for
  proxies that don't send the header. Direct `http://` access is unchanged.

## [0.11.3] — 2026-11-07

### Added
- **A UniFi threats dashboard** (`/firewall/unifi/threats`), a **Threats** tab
  beside the UniFi firewall view. IDS/IPS detections by risk (stacked on the
  timeline), blocked vs detected only, and incoming vs **outgoing** — a device
  inside contacting something malicious, called out in its own KPI. Panels for
  signatures (with ID and policy), remote addresses, local hosts, ports,
  applications and countries, a map of where threats come from, and the newest
  detections in full. Every value filters; range, zoom, search and Raw work as
  everywhere else.
- **UniFi detections are stored in full** in a new `unifi_threats` table —
  risk, CEF severity, signature ID, policy and policy type, direction, packets
  and message, which the firewall shape had no room for. They still appear on
  the firewall dashboard too. On the first start after upgrading, the table is
  filled from the detections already stored, so the page starts with history.

### Changed
- **Retention covers every table a log type keeps**, not just the one named
  after it, so the threats table ages out with everything else.

## [0.11.2] — 2026-11-07

### Added
- **`easylog --version` and `easylog --help`.** Previously any argument was
  ignored and the server started — so checking the installed version started a
  second instance. Now `--version` (`-V`) prints the version, `--help` (`-h`)
  explains where the config comes from, and anything else is an error (exit 2).

### Changed
- **UniFi discovery broadcasts are no longer stored.** A UniFi gateway
  announces itself on each network with a UDP broadcast to port 10001, and each
  network's "Block All" rule logs it several times a minute — most of a typical
  gateway's firewall log. Exactly those lines are now skipped at ingest
  (counted as unparsed); other broadcasts and other traffic to port 10001 are
  kept. Rows already stored stay until retention removes them.
- **UniFi rule names drop the chain UniFi puts in front of them.**
  `[DMZ_LAN]Block All Traffic` is now `Block All Traffic`; the chain stays in
  its own panel and filter. Only the line's own chain is removed, so a rule you
  named `[Plex] …` keeps its bracket. Rows already stored are renamed once at
  startup, so the rules panel doesn't list each rule twice.

### Fixed
- **Firewall events from a device with a wrong clock — or a local time — no
  longer land hours off on the timeline.** Cisco ASA and Palo Alto stamp their
  local time with no zone, which EasyLog stored as UTC, so on a firewall not set
  to UTC every event sat hours away from when it happened. A device's own
  timestamp is now used only when it is within 10 minutes of when EasyLog
  received the line (it is the more precise of the two); otherwise the arrival
  time is used. This applies to every firewall type, including UniFi's
  IDS/IPS events. Rows already stored keep their time.

## [0.11.1] — 2026-11-07

### Added
- **UniFi IDS/IPS threat detections.** The UniFi Gateway type now also reads
  the CEF events the UniFi Network application sends to a SIEM server, so
  "Threat Detected" events land on the same dashboard as firewall-rule hits:
  source and destination with ports, application, the IPS signature as the
  rule, the zone, and the gateway's own timestamp. `act=allowed` (IDS in
  detect-only mode) counts as allowed, a blocking IPS as a deny. CEF events with
  no traffic in them (clients, devices) are left unparsed. Records sent without
  a syslog hostname, as UniFi sends them, are rejoined so nothing is lost.
- **Top applications** on the UniFi dashboard; the rule and chain panels are
  now "Top rules & signatures" and "Top chains & detections".

### Changed
- The UniFi tab in **Sending logs** follows the current UniFi Network
  settings: SIEM server, the Firewall Default Policy and Security Detections
  contents, and syslog logging per firewall policy.

## [0.11.0] — 2026-11-07

### Added
- **UniFi Gateway log type, under Firewalls.** Point a UniFi gateway's remote
  syslog (UDM, UDM Pro/SE, UCG, UXG, USG) at EasyLog, turn on syslog logging
  for the firewall rules to watch, and register it as type **UniFi Gateway**.
  Each logged packet is read from its iptables log line: the verdict (accept,
  or drop / reject / block), source and destination with ports, protocol, the
  in/out interfaces, the rule (by its UniFi name when the firmware includes
  `DESCR`, otherwise chain and number) and the chain. Both the newer
  `[WAN_LOCAL-D-…]` and older `[WAN_IN-2000-D]` prefixes work, IPv4 and IPv6.
- **The UniFi dashboard at `/firewall/unifi`** is the shared firewall view —
  deny rate, allow/deny split, top sources, destinations, ports and countries,
  world map — plus **Top firewall rules** and **Top chains**, each clickable to
  filter. Chains tell traffic through the gateway (`WAN_IN`) from traffic aimed
  at the gateway itself (`WAN_LOCAL`).

## [0.10.0] — 2026-10-31

### Added
- **Linux log type, under a new Systems category.** Point a server's rsyslog
  at EasyLog (`*.* @EASYLOG_IP:514`) and register it as type **Linux**. Every
  line is kept — a source maps to one type, and a server forwards everything —
  with its program and PID, and the security events are read into structured
  fields: SSH logins (accepted, failed, invalid user, dropped before auth;
  OpenSSH 9.8+ `sshd-session` included), sudo and su in both the util-linux and
  shadow wordings (refusals included), PAM authentication failures for services
  that don't log their own (console login, FTP, mail …), and account and group
  changes. BSD and RFC 5424 syslog headers both work.
- The dashboard at `/system/linux` leads with failed logins, attacking IPs,
  invalid usernames, successful logins and sudo use; stacks every line by kind
  on the timeline; and has the attacking addresses with their country, the
  usernames tried, a world map of failed logins, a **Recent logins** table,
  sudo/su and account-change tables, and the busiest servers and programs.
  Everything filters and composes with search, the range and the pinned
  timeline window, as on every other dashboard.
- The world-map card can count something other than requests, so the Linux map
  reads "failed logins" in its title, legend and tooltips.

## [0.9.1] — 2026-10-28

### Security
- **rustls 0.23.43 → 0.23.46** (RUSTSEC-2026-0285, -0346, -0348, -0349). rustls
  is only a *build* dependency here — DuckDB's build script uses it to fetch
  over HTTPS — so the shipped binary never contained it and none of the four
  advisories was reachable at runtime. Updated so `cargo audit` is clean again.
- **DuckDB 1.5.5 → 1.5.6** (`duckdb` / `libduckdb-sys` 1.10506.1), which moves
  its build-time archive extractor from `zip` 6 to 9 (RUSTSEC-2026-0367, -0368,
  -0369). Like rustls, `zip` only runs while compiling DuckDB and was never in
  the binary. The DuckDB engine itself is a patch release: databases written
  by earlier versions open and keep ingesting unchanged. Pinned to the 1.5 line
  on purpose; `libduckdb-sys` 1.20000 is DuckDB 2.0 and needs its own upgrade.
- **rustls-webpki 0.103.16 and webpki-roots 1.0.11** (RUSTSEC-2026-0382,
  -0381), the same build-time HTTPS path as rustls.
- **tokio 1.53.1 → 1.54.1** for the `AsyncFd` unsoundness warning
  (RUSTSEC-2026-0386). EasyLog never constructs an `AsyncFd`, so it wasn't
  affected; this is the one runtime crate in the batch.

## [0.9.0] — 2026-09-09

### Added
- **EasyWAF log type, under a new WAF category.** EasyLog parses the EasyWAF
  0.9.0 event log — logfmt over syslog, one line per proxied request — and gives
  it a dashboard of its own at `/waf/easywaf`. The parser splits on whitespace
  *outside* quotes (honouring `\\` and `\"`) so the attacker-influenced `path`
  and `reason` cannot forge a field, ignores unknown keys so new EasyWAF fields
  don't break ingestion, keeps an absent `score` distinct from `score=0`, and
  drops a line missing `ts`, `verdict` or `client` rather than storing part of it.
- The dashboard is built around what the WAF **let through**: alongside blocked
  and block rate, a **Served anyway** card counts `would_block` + `would_challenge`
  — requests an enforcing policy would have refused. Verdicts are stacked on the
  timeline and split worst-first, there is a per-appliance/site table (the view a
  single EasyWAF cannot produce), top rules fired (the `rules` list unnested),
  and top clients, paths, hosts and countries with the world map. Every figure
  filters, and filters compose with search, the range and the pinned timeline
  window as on every other dashboard.

## [0.8.0] — 2026-09-01

### Added
- **Click a timeline bar to filter the dashboard to that period.** Every bar on
  "Requests over time" is now a link: clicking the 2am bar bounds the whole page
  — KPIs, charts, panels, world map, raw view and download — to 02:00–03:00, and
  the timeline re-buckets *inside* that hour (five-minute bars) so a further
  click narrows again, down to a minute. The window is a removable chip shown in
  your browser's timezone, it composes with search and every drill-down filter,
  and it lives in the URL (`?from=&to=`, epoch seconds) so a pinned view can be
  shared. Picking a time range clears it. On all dashboards — web, firewall and
  general — and in the raw view.

## [0.7.2] — 2026-08-28

### Security
- **Dependency advisories cleared (`cargo audit` reports none).** `maxminddb`
  moves 0.24 → 0.30 for RUSTSEC-2025-0132 (its `open_mmap` marked an unsafe
  memory-mapping operation as safe — EasyLog never called it, opening the
  database by read or from the embedded bytes, so this was not exploitable
  here), and the remaining advisories were in transitive crates cleared by
  refreshing the lock: `crossbeam-epoch` (RUSTSEC-2026-0204) via tera, plus
  `anyhow`'s unsoundness warning (RUSTSEC-2026-0190). Two more — `quinn-proto`
  (RUSTSEC-2026-0185) and `rkyv` (RUSTSEC-2026-0235) — were stale lock entries
  for crates nothing actually built, and are gone with the refresh: the
  dependency count drops from 349 to 271.

## [0.7.1] — 2026-08-28

### Fixed
- **The overview returned an internal error once general logs existed.** The home
  page reads every log type through a single union that selects `country` and
  `country_code`, and the general table has neither — there is no client address
  in an unparsed line to resolve — so DuckDB rejected the query and the page
  500'd on any 0.7.0 install. A type now declares whether it stores geolocation,
  and those that don't contribute NULLs: they still count towards the totals and
  the by-type breakdown, and appear as "Unknown" in the country pie. Dashboards
  and ingestion were unaffected.

## [0.7.0] — 2026-08-17

### Added
- **General logs — a type that keeps the line, unparsed.** Point a source at
  **General logs** and every message is stored exactly as it arrives, whatever
  the format: no parser, nothing dropped. Its dashboard answers what the data
  can — lines over time, top senders, hostnames and tags — and hands the rest to
  the Raw view, with search covering the message text itself. It sits in a new
  **General** navigation category. Unregistered hosts and lines a typed parser
  rejects are still dropped: this is a type you choose, not a catch-all.

### Fixed
- **General logs keep the whole line.** A syslog parser takes the first token
  after the hostname as the tag, so a line whose first word only looked like one
  ("a bare line…") arrived missing that word. The envelope now carries the
  message with its tag restored, and that is what the general type stores.

## [0.6.1] — 2026-08-17

### Fixed
- **Searching from the raw view returned "duplicate field `view`" (HTTP 400).**
  The form carried the active filters as hidden fields *and* added its own
  `view=raw`, so submitting it sent the parameter twice. The preserved fields now
  leave `view` and `limit` to the template, which also means a new search starts
  at the first page of lines instead of keeping the previous "Load more" depth.

## [0.6.0] — 2026-08-17

### Added
- **Raw view on every dashboard.** A **Raw** button swaps the charts for the
  actual log lines behind them, newest first, and **Dashboard** swaps back. It
  isn't a separate page: the time range, every drill-down filter and the search
  term still apply, so the lines shown are exactly the events the charts were
  summarising, and `?view=raw` in the URL keeps that shareable. 200 lines at a
  time with **Load more**, and **Download** streams every matching line as a
  `.log` file (read in batches so a large export doesn't hold the database lock
  and stall ingestion; capped at 500,000 lines, which the file states if hit).
- **EasyLog now keeps its own logs**, under `/var/log/easylog` by default:
  `easylog.log` for operations — startup and config, the geolocation database in
  use, retention prunes and compactions, and a per-minute ingest summary
  (received / stored / unparsed / unknown source / queue-full drops) — and
  `audit.log` for actions taken through the UI: sign-ins and failed attempts,
  sign-outs, first-run admin creation, and sources added or removed, each with
  the account and the client address. Both roll daily and keep `log_keep_days`
  files (default 14), so no logrotate is required; the systemd unit creates the
  directory via `LogsDirectory`. Everything still goes to stdout as well, so
  `journalctl -u easylog` is unchanged, and an unwritable log directory logs a
  warning and carries on rather than stopping the service. Set `log_dir = ""`
  for stdout only.
- **Search on every dashboard.** A search box next to the time-range selector
  matches free text across the fields that dashboard cares about — URL, client
  IP, user agent, referer and host on the web types (plus routers/services or
  backends/servers), and source, destination, port, rule, application, zone and
  protocol on the firewalls. Matching is case-insensitive substring, so
  `203.0.113` finds a subnet and `/admin` finds every path containing it.
  Search is part of the filter set: it narrows the KPIs, timeline, panels and
  world map alike, composes with the range and any drill-down, shows as a
  removable chip, and is carried in the URL so a search is shareable.

### Fixed
- **Cisco ASA and PAN-OS now store the whole message.** Both formats have a
  leading token that syslog parsers mistake for a tag and strip — the ASA's
  `%ASA-4-106023:`, PAN-OS's `1,<receive time>`. The parsers already recovered it
  to read the event, but stored the truncated remainder, which the new raw view
  made visible. They now store the line they actually parsed.
- **Firewall tables now gain new columns on upgrade.** `CREATE TABLE IF NOT
  EXISTS` doesn't add columns to a table that already exists, so a database
  created by an earlier build was missing `application` and failed any query
  touching it. The column is now added explicitly, as the web tables already do.

## [0.5.0] — 2026-08-16

### Added
- **Firewall log types, in a new Firewalls category.** **Cisco ASA** (the
  connection and access-decision message IDs: 106023, 106100, 106001 and the
  302013/14/15/16 pairs) and **Palo Alto / PAN-OS** (TRAFFIC records, with
  App-ID and security-rule panels). Both feed a dashboard built for firewall
  questions rather than web ones: deny rate and denied counts as headline KPIs,
  an allow/deny split, top sources, destinations, destination ports and rules,
  and the world map keyed on the **source** address — where traffic came from.
- **HAProxy log type + dashboard.** Parses `option httplog`, mapping the total
  session timer (Tt) to the request duration and adding **Top backends** and
  **Top servers** panels you can filter by. Aborted sessions (`-1` timers, no
  status) are kept without inventing a negative duration; tcplog lines and
  HAProxy's own notices are ignored.
- **Caddy log type + dashboard.** Parses Caddy v2's JSON access log (`log {
  format json }`), including the nested `request` object, seconds-based
  `duration`, and the `client_ip` / `remote_ip` / `remote_addr` variations across
  Caddy versions. Non-access entries sharing the log stream are ignored.

### Changed
- **Dashboards are grouped by category.** The navigation is now two rows: the
  first selects a category (Web and Firewalls today; 3rd parties when those types
  land), the second lists that category's dashboards. Both are built from the
  log-type registry — a new format brings its own navigation entry, with no
  template edits — and the source dropdown groups the same way.
- **The overview reads every log type in three queries** instead of four per
  type, by unioning the tables rather than visiting each in turn — the page cost
  no longer grows with the number of supported formats.
- **Dashboard URLs moved under their category**: `/web/apache`, `/web/nginx`,
  `/web/traefik` (and `/web/apache/recent`), with the new types at `/web/caddy`,
  `/web/haproxy`, `/firewall/cisco_asa` and `/firewall/panos`. The old flat paths redirect
  permanently, carrying the query string, so bookmarked and shared filter links
  keep working.

## [0.4.1] — 2026-08-16

### Added
- **Data retention.** A new `retention_days` setting deletes events older than
  the window from every log type, at startup and hourly thereafter, so a
  long-running collector stays within bounds. Defaults to `0` — keep everything
  — so existing installs are unchanged until you opt in. Events are aged by
  their timestamp, falling back to when EasyLog received them, so lines with an
  unparsable timestamp are pruned too.
- **Database compaction.** DuckDB reuses the space freed by deleted rows but
  never shrinks its file, so pruning alone bounds growth without returning disk
  to the OS. With `auto_compact` (default `true`), EasyLog rewrites the database
  at startup when a significant share of the file is dead space — before
  ingestion begins, keeping the original until the new file is in place, so an
  interrupted compaction leaves the database untouched.
- **Storage KPI** on the overview: database size on disk and the active
  retention window.

### Changed
- **The bundled geolocation database is now refreshed at release time.** DB-IP
  republishes DB-IP Lite monthly, so the release workflow downloads the current
  edition and compiles that into the published binaries instead of shipping
  whatever was last committed. If the download fails or doesn't validate, the
  release still goes ahead with the committed copy.

## [0.4.0] — 2026-08-15

### Added
- **IP geolocation on every dashboard.** EasyLog now resolves each client IP to a
  country at ingest time and surfaces it across the UI:
  - A **Countries** KPI and a **Top countries** panel (click a country to filter the
    whole dashboard to its traffic) on the Apache, Nginx, and Traefik dashboards.
  - A **Countries** KPI and a **Logs by country** pie on the Home overview.
  - A **world map** on every dashboard and the overview, shaded by request volume
    over five log-scaled steps so a single dominant country doesn't flatten the
    rest. Hovering a country shows its request count; on the dashboards, clicking
    one applies the same country filter as the Top-countries panel, composing with
    the active time range and any other filters. The map is a Natural Earth
    (public domain) SVG compiled into the binary and shaded server-side — no chart
    library, no external requests.
  - Country lookups are fully offline. EasyLog **bundles the DB-IP Lite country
    database** (embedded in the binary — nothing to install), and you can point
    `geo_db_path` at an external MaxMind-format `.mmdb` (e.g. MaxMind GeoLite2) to
    override it.
  - New `country` / `country_code` columns are added to existing databases
    automatically on upgrade (backfilled for new rows only).
  - Attribution: IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0).

## [0.3.2] — 2026-06-17

### Changed
- **Config is no longer overwritten on upgrade.** The default `easylog.toml` is
  installed to `/etc/easylog/easylog.toml` **only on first install** (copied by the
  post-install script from `/usr/share/easylog/`) and left untouched on every
  upgrade — it's no longer registered as a dpkg conffile / rpm `%config`. EasyLog
  fills in defaults for any keys missing from an older config, so upgrades never
  disturb your settings.

### Fixed
- **Service now reliably restarts on upgrade.** The post-install hook used
  `systemctl try-restart`, which is a no-op when the unit isn't "active" at that
  instant (e.g. after a crash/OOM). It now runs `systemctl restart` on upgrade,
  which also brings the service back if it had stopped. Verified against the
  built `.deb`.

## [0.3.1] — 2026-06-17

### Fixed
- **High memory use.** DuckDB defaults its memory limit to ~80% of system RAM and
  its buffer manager holds onto what it claims, so EasyLog's RSS could grow to
  hundreds of MB. It now applies a configurable cap (`duckdb_memory_limit`,
  default `256MB`) and thread count (`duckdb_threads`, default `2`) when opening
  the database.

## [0.3.0] — 2026-06-17

### Added
- **nginx log type + dashboard.** nginx's default `combined` access log shares
  Apache's format, so it reuses the Apache parser into an `nginx` table and serves
  a `/nginx` dashboard. The combined-log dashboard renderer is now shared and
  parameterized by table/route, used by both Apache and nginx. `nginx` appears in
  the `/sources` log-type dropdown automatically.
- **Light/dark theme toggle** in the navbar. The choice is saved in
  `localStorage` and applied before paint (no flash), across the app and the
  login/setup pages. Defaults to dark.

### Fixed
- **deb upgrades now always restart the service.** The post-install hook only
  restarted when the unit reported as `enabled`, which could be skipped on some
  setups (leaving the old binary running until a manual restart). It now
  unconditionally `try-restart`s on upgrade, matching the rpm behaviour.

## [0.2.2] — 2026-06-16

### Added
- **Home overview stats.** The home page now shows cross-log-type KPIs (total
  logs, last-24h count, average logs/min, configured sources) and two CSS pie
  charts — **logs by source** and **logs by type** — with legends. Aggregated
  across every log type's table; no charting library (pure conic-gradient).

### Fixed
- **Timeline now spans the full selected range**, zero-filling empty buckets. The
  chart previously only drew buckets that had data, so e.g. the weekly view
  collapsed to a single bar when only the current day had logs. It now always
  shows all buckets for the range (24 hours, 7 days, 30 days, 12 months, …) with
  empty ones as gaps.

## [0.2.1] — 2026-06-15

### Changed
- **Dashboard timeline shows times in the browser's local timezone** instead of
  UTC. The server sends each bucket's UTC epoch + a granularity hint, and the
  page formats x-axis labels and tooltips client-side via the browser's locale.

## [0.2.0] — 2026-06-13

### Added
- **Traefik log type** (JSON access logs) — the second pluggable log type. Parses
  Traefik's `format: json` access log and serves a dedicated `/traefik` dashboard:
  KPI cards (incl. average and p95 request duration), requests timeline, status
  breakdown, and top paths / client IPs / **routers** / **services**, all with
  click-to-filter drill-down and the time-range selector. `traefik` appears in the
  `/sources` log-type dropdown automatically.

## [0.1.4] — 2026-06-13

### Added
- **Y-axis on the "Requests over time" chart** — scale labels (max / midpoint / 0)
  with gridlines, so bar magnitudes are readable, not just relative.
- **Authentication.** The web UI is now gated behind a single admin account. On
  first run a `/setup` page creates the admin (bcrypt-hashed); afterwards `/login`
  is required, with a Logout button in the navbar. Sessions are stateless signed
  cookies (HttpOnly, SameSite=Lax); the signing key is generated once and
  persisted, so logins survive restarts. `/health` and `/static` stay public, and
  **syslog ingestion is unaffected** — only the web UI is protected.
- **Version badge** in the lower-right corner of every page, showing the running
  EasyLog version (`{{ version() }}`, from the crate version at compile time).

## [0.1.3] — 2026-06-13

### Added
- **Apache Common Log Format support.** The parser now accepts both Common
  (`%h %l %u %t "%r" %>s %b`) and Combined formats — the trailing referer and
  user-agent are optional. Previously Common-format lines (e.g. from
  `mod_autoindex` / default vhosts) were dropped as unparseable.

### Fixed
- **Service failed to start after a package upgrade (`status=200/CHDIR`).** The
  packages had no post-install hook, so `systemctl daemon-reload` never ran on
  upgrade and systemd kept the previous unit (whose `WorkingDirectory` the new
  package had removed). The deb/rpm now run `daemon-reload` + `try-restart` on
  install/upgrade. (Upgrading *to* this version still needs a one-time manual
  `systemctl daemon-reload && systemctl restart easylog`.)

## [0.1.2] — 2026-06-13

### Added
- **Dashboard time-range selector** (`?range=`): bound the whole Apache dashboard
  to the last **hour / 24h (default) / week / month / year**. The window is
  applied to every aggregation (requests, KPIs, status, top-N), the timeline
  re-buckets to suit the range (5-min → hour → day → month), and the range is
  preserved across drill-down filters.
- Browser **favicon** matching the navbar mark (the `bi-stack` glyph in the brand
  blue, an embedded SVG), served at `/static/favicon.svg` and `/favicon.ico`.

### Changed
- **Single self-contained binary:** the web templates and static assets
  (Bootstrap + icons) are now compiled into the binary (`include_str!` /
  `include_bytes!`) and served from memory, so EasyLog no longer needs
  `templates/` or `static/` on disk. The deb/rpm ship only the binary, config,
  and systemd unit (which drops its `WorkingDirectory`); the `tower-http`
  dependency was removed.

## [0.1.1] — 2026-06-13

### Fixed
- **systemd unit failed to start (`status=217/USER`) in LXC/containers:** the unit
  used `DynamicUser=yes` and mount-namespace sandboxing, which are unreliable in
  LXC. It now runs as root (normal for a syslog collector binding :514) with only
  `StateDirectory` + `NoNewPrivileges`, so it starts portably across hosts and
  containers.

### Added
- **Dashboard drill-down filters:** clicking a client IP, URL, or status code on
  the Apache dashboard filters the entire dashboard to matching requests
  (`/apache?ip=…&path=…&status=…`). Filters stack across dimensions, show as
  removable chips with a "Clear all", and a "no requests match" state keeps the
  filter bar reachable. Filter values are bound as SQL parameters.
- `examples/rsyslog/apache-access.conf` — ready-to-edit rsyslog config for
  forwarding Apache access logs to EasyLog (also shipped in the deb/rpm under
  `/usr/share/doc/easylog/examples/`).

### Changed
- Rewrote `README.md` with a professional structure: features, architecture
  diagram, package/source installation, configuration, usage (including Apache
  log-forwarding via `logger`/`rsyslog`), an endpoints table, and a roadmap.

## [0.1.0] — 2026-06-12

### Added
- Axum web service with tracing/logging (`tracing` + `tracing-subscriber`,
  `RUST_LOG`-controlled); `GET /` landing page and `GET /health` liveness probe.
- **Syslog ingestion:** UDP + TCP listeners (RFC3164/RFC5424 via `syslog_loose`)
  on a configurable port (default 514).
- **Pluggable log types:** `LogType` trait + `Registry`; each type owns its
  DuckDB schema and parse/ingest logic.
- **Apache log type:** Combined Log Format parser (method/path/protocol, status,
  bytes, referer, user-agent, UTC-normalized timestamp) with unit tests.
- **DuckDB storage:** embedded columnar store; per-type schema init at startup.
- **Log source management UI** (`/sources`): add and remove log sources
  (name + IP address + log type) from the browser, backed by DuckDB; sources
  load into an in-memory routing map at startup and reload on every change, so
  edits take effect without a restart. Input is validated (valid IP, known log
  type, non-empty name).
- **Apache dashboard** (`GET /apache`): live DuckDB aggregations over the parsed
  rows — KPI cards (requests, unique client IPs, bytes served, error rate),
  a per-hour requests timeline (last 24h), an HTTP status-class breakdown, and
  top-10 URLs and client IPs. Dependency-free, server-rendered CSS bar charts;
  empty-state when no logs have arrived.
- Tera templating (`templates/base.html`, `index.html`, `sources.html`,
  `apache.html`) and a home page at `/`.
- Temporary `GET /apache/recent` JSON endpoint for verifying ingestion.
- `config/easylog.toml` (syslog/web ports, db path); overridable via
  `EASYLOG_CONFIG`.
- **Packaging:** `.deb` and `.rpm` for x86_64 and arm64, with a systemd unit and
  a default config, built and published on tag via GitHub Actions.

### Changed
- **Professional Bootstrap 5.3 UI** (dark theme): rebuilt all pages on Bootstrap
  components — responsive navbar, cards, tables, forms, badges, and progress-bar
  charts. Bootstrap CSS/JS and Bootstrap Icons are vendored under `static/` and
  served locally (`/static`, via `tower-http`), so the UI works fully offline.
- Syslog routing resolves the log type from the DB-backed source map (by source
  IP), configured via the web UI rather than a static config table.
- **Decoupled syslog ingestion:** the UDP/TCP receive loops no longer write to
  DuckDB inline. They parse the envelope, resolve the log type, and push a work
  item onto a bounded `tokio::sync::mpsc` channel; a dedicated background writer
  task drains the channel and inserts rows in batched transactions (up to 1024
  items per `BEGIN/COMMIT`), amortizing the DB lock and per-statement commit
  cost. As a secondary burst mitigation, the UDP socket is built via `socket2`
  with an enlarged receive buffer: on Linux it uses `SO_RCVBUFFORCE` (bypasses
  the `net.core.rmem_max` clamp; the privileged :514 listener has the required
  capability) and falls back to portable `SO_RCVBUF`; the kernel-granted size is
  logged at startup so an unprivileged deploy can see whether `rmem_max` must be
  raised.

### Fixed
- **UDP packet loss under bursts:** each datagram used to be inserted
  synchronously while the single UDP recv loop held the DuckDB mutex, so a
  no-delay burst stalled the loop and the kernel dropped incoming datagrams
  (a ~29-packet burst could land 0 rows, while spacing sends 10 ms apart landed
  all of them). With receiving now decoupled from writing, the recv loop drains
  the socket fast: a 500-packet no-delay burst lands all 500. Bursts large
  enough to overflow the kernel UDP socket buffer are still subject to
  kernel-level drops (inherent to UDP), but no longer to writer back-pressure.

# Dashboards

<figure markdown="span">
  ![An EasyLog web dashboard](assets/screenshots/web-dashboard.jpg){ loading=lazy }
  <figcaption>A web dashboard: the category and vendor navigation, KPI cards, and requests over time.</figcaption>
</figure>

Each log type has its own dashboard, and the home page rolls everything up:

*   **KPI cards** — requests, unique client IPs, bytes served, error rate (and avg/p95 duration for Traefik).
*   **Requests over time** — a zero-filled timeline that spans the whole selected range, shown in **your browser's local timezone**. Every bar is clickable: see [Zooming into a period](#zooming-into-a-period).
*   **Status codes** — 2xx / 3xx / 4xx / 5xx breakdown; click a class to filter.
*   **Top URLs & client IPs** (and **routers / services** for Traefik) — click any row to filter the whole dashboard. Filters stack and are shareable by URL.
*   **Requests by country** — a **Top countries** panel and a world map shaded by request volume; hover a country for its exact count, click it to filter.

Use the time-range buttons (**Hour · 24h · Week · Month · Year**) to bound everything, and click chart elements — including the timeline's bars — to drill in — the URL captures the active filters, so views are bookmarkable.

## Zooming into a period

Spotted a spike at 2am? **Click the bar.** The whole dashboard — KPIs, charts, panels, world map, and the raw view behind it — is pinned to that period, 02:00 to 03:00, and the timeline re-buckets *inside* the hour into five-minute bars. Click one of those and you are down to five minutes; keep going and you reach a minute. It is the fastest way from "something happened around then" to the handful of lines that caused it.

The pinned period appears as a removable chip (in your local timezone, like the timeline labels), stacks with search and every drill-down filter, and lives in the URL as `?from=&to=` epoch seconds — so a zoomed-in view is as shareable as any other. Removing the chip, or picking a time range, returns to the plain range.

On the firewall dashboards, an event is placed at the firewall's own timestamp when that agrees with when EasyLog received it (to within 10 minutes), and at the arrival time otherwise — so a firewall logging its local time, or one with a wrong clock, still lines up with everything else.

## From charts to the actual lines

Every dashboard has a **Raw** button. It replaces the charts with the log lines behind them — newest first — and the **Dashboard** button switches back. It's a mode of the dashboard rather than a separate page, so the time range, every drill-down filter and the search term still apply: narrow to what you're investigating, hit Raw, and you're looking at exactly those events as the device sent them. The URL carries `view=raw`, so that stays shareable too.

Lines load 200 at a time with **Load more**, and **Download** saves every line matching the current filters as a `.log` file — handy for handing evidence to someone or grepping offline. Large exports are read in batches so they never stall ingestion, and stop at 500,000 lines (the file says so if it gets there).

## Searching

Every dashboard has a **search box** beside the range selector. It matches free text across the fields that type records — URL, client IP, user agent and host on the web dashboards (plus routers/services or backends/servers), and source, destination, port, rule, application, zone and protocol on the firewalls.

Matching is case-insensitive substring, so `203.0.113` finds a whole subnet, `/admin` finds every path containing it, and `443` finds traffic to that port. Search behaves like any other filter: it narrows the KPIs, the timeline, every panel and the world map together, stacks with whatever drill-down is already active, appears as a removable chip, and is part of the URL — so a search is as shareable as any other view.

Dashboards are grouped by **category** in the navigation: the top row picks a category — **Web**, **Firewalls**, **WAF**, **Systems**, **General**, with **3rd parties** appearing as those log types land — and the row beneath it lists that category's dashboards. Each dashboard lives under its category, e.g. `/web/apache` or `/waf/easywaf`; the older flat paths such as `/apache` redirect there, so existing bookmarks keep working.

## The WAF dashboard

EasyWAF's dashboard asks a different question from the firewall ones. A firewall dashboard splits traffic two ways — allowed or denied. A WAF has six verdicts, and the interesting ones are not the blocks:

*   `blocked` — refused, the attack stopped.
*   `would_block` / `would_challenge` — **served**, because the policy is in DetectionOnly. An enforcing policy would have refused them.
*   `scored` — served because the rules that matched didn't reach the block threshold. This is where reconnaissance shows up.
*   `challenged`, `passed` — a CAPTCHA was shown, or nothing matched at all.

<figure markdown="span">
  ![The EasyWAF dashboard](assets/screenshots/easywaf-dashboard.jpg){ loading=lazy }
  <figcaption>The EasyWAF dashboard during an attack burst: blocked at the foot of each bar, and the Served anyway card beside the block rate.</figcaption>
</figure>

So the dashboard leads with a **Served anyway** card counting `would_block` + `would_challenge` — on a DetectionOnly policy that is the number that justifies enforcing — and stacks all six verdicts on the timeline, worst at the foot of each bar. Below it, **By appliance and site** repeats the split for every EasyWAF sending in, which is the view a single appliance cannot produce and the main reason to ship the logs at all. **Top rules fired** unnests the rule list, so a rule dominating `scored` against ordinary traffic stands out as a tuning candidate, while one dominating `blocked` is doing its job. Everything filters, and filters stack: rule 942100 + verdict `scored` + last hour is three clicks.

## The UniFi threats dashboard

A UniFi gateway's intrusion detection reports every hit as a "Threat Detected" event. The firewall dashboard already counts those as allowed or denied traffic; the **Threats** tab beside it (`/firewall/unifi/threats`) asks the questions a detection raises instead:

* **How bad.** UniFi rates each detection low, medium or high risk, and the timeline stacks them that way — a burst of high-risk detections shows as a red band.
* **Did it get through.** *Blocked* means intrusion prevention stopped it; *detected only* means intrusion detection saw it and let it pass. If most of your threats are "detected only", UniFi is in detection mode.
* **Which way.** Most threats are *incoming* — something outside probing in. An **outgoing** threat is a device inside your network contacting something malicious, the likeliest sign of an infected device, so it has a KPI card of its own that turns red when there are any.
* **Who and what.** The signatures that fired (with their ID and the policy behind them), the *remote* addresses — the outside party, whichever way the traffic went — the *local hosts* inside involved, the ports and applications, and a map of where the remote parties are.

The newest 20 detections are listed with all of that on one line. Like every dashboard, any value is a click-to-filter link, the timeline zooms on click, and Raw shows the CEF records behind the page.

Detections stored before this page existed are not lost: on the first start after upgrading, EasyLog fills it from the records it already kept.

## The Linux dashboard

A server's log is mostly routine — cron, the kernel, systemd — with the security story scattered through it. The Linux dashboard keeps every line but leads with that story:

*   **Who is trying to get in.** *Failed logins*, *Attacking IPs* and *Invalid users* (names tried that don't exist), then the attacking addresses with their country, the usernames they guess, and a map of where failed logins come from.
*   **Who did get in.** *Recent logins* lists every successful login with server, user, address, country and method. After a burst of failures, a login from one of those addresses is the line that matters.
*   **What they did with it.** sudo and su, with refusals (wrong password, not in sudoers) highlighted, and account and group changes.
*   **Everything else**, by server and by program, and as raw lines.

The timeline stacks every line by kind — failed logins at the foot, then refused privilege, account changes, sudo/su, logins and other lines — so an attack shows as a red band against the grey of routine logging. A single SSH attempt can log several lines (invalid user, failed password, a disconnect), so *Failed logins* counts only rejected authentications and *Attacking IPs* counts addresses. Times are when EasyLog received each line, since a classic syslog timestamp carries no year or zone.

## The Windows dashboard

A Windows machine logs thousands of routine events for each one that matters. The Windows dashboard keeps them all and puts the security story first:

*   **Who is trying to get in.** *Failed logons* (including a domain controller's Kerberos and NTLM failures), *Attacking IPs* and *Lockouts*, then the attacking addresses with their country, the account names tried, **why Windows refused them** — wrong password, unknown user, account disabled, outside logon hours — and a map of where failed logons come from.
*   **Who did get in.** *Recent logons* lists logons by people with the account, the **logon type** (console, network, Remote Desktop, cached…) and the address and workstation they came from. Logons by the computer itself, by services and by system accounts are kept but left out of the count, or they would drown it.
*   **What changed.** Accounts created, enabled, disabled, reset or deleted, members added to or removed from groups, lockouts, **cleared logs** and **newly installed services**, each with who did it. A cleared log or a new service is highlighted in red: both are classic signs of someone covering their tracks or settling in.
*   **Admin activity.** Logons that were given administrator privileges, logons with explicit credentials (`runas`, mapped drives), and — when process auditing is on — every new process with its command line.
*   **Everything else**, by computer, channel and event ID (each with Windows' own description), and as raw events.

The timeline stacks every event by kind — failed logons and lockouts at the foot, then cleared logs and new services, account and group changes, admin activity, logons, new processes and other events. An event's time is Windows' own when NXLog sends it with a time zone and it agrees with when EasyLog received it (to within 10 minutes); otherwise — Snare's and NXLog's default zoneless times — it is the arrival time.

## Where your traffic comes from

Each client IP is resolved to a country as the log line is ingested, so every dashboard — and the home overview — can show traffic geographically.

<figure markdown="span">
  ![The world map on the EasyLog Apache dashboard](assets/screenshots/world-map.jpg){ loading=lazy }
  <figcaption>Requests by country, shaded over five steps. Clicking a country filters the whole dashboard to its traffic.</figcaption>
</figure>

The shading uses a **logarithmic scale**, so a single dominant country doesn't flatten everything else into one shade. Clients that can't be placed on the map — private-network addresses (`10.0.0.0/8`, `192.168.0.0/16`, …) and unresolved IPs — are never silently dropped: they're counted under the map and listed in the Top-countries panel as *Private network* and *Unknown*.

The map composes with everything else on the page: pick a range, click a status class, then click a country, and the KPIs, timeline, and tables all follow. Country filters appear as removable chips like any other filter.

!!! note "Lookups are offline, and swappable"
    EasyLog **bundles the DB-IP Lite country database** in the binary — nothing to install, and no IP ever leaves your machine. To use a fresher or more detailed database, point `geo_db_path` at any MaxMind-format `.mmdb` (e.g. MaxMind GeoLite2) and restart. Countries are resolved **at ingest time**, so a database change applies to newly received logs, not to rows already stored.

// =============================================================================
// web/windows.rs — Windows dashboard (GET /system/windows)
//
// A Windows machine logs thousands of routine events for each one that matters.
// This dashboard puts the security story first and keeps everything else one
// click away:
//
//   * who is trying to get in: failed logons, lockouts, the addresses and
//     account names behind them, why Windows refused them, and where in the
//     world they come from;
//   * who did get in: logons by people (machine and service logons are left
//     out), with the logon type — console, network, Remote Desktop — and the
//     address;
//   * what changed: accounts created, reset, disabled or deleted, members
//     added to groups, logs cleared, services installed — with who did it;
//   * admin activity: special-privilege logons and explicit credentials
//     (runas), and new processes when process auditing is on;
//   * everything else, by computer, channel and event ID, and as raw lines.
//
// The timeline stacks every event by kind, so an attack shows as a red band
// against the grey of routine logging, and a cleared log stands out in orange.
//
// Every panel is a drill-down link, filters stack as removable chips, and the
// range, the pinned timeline window (?from=&to=) and search compose into one
// parameterized WHERE clause — the same contract as every other dashboard.
// =============================================================================

use std::sync::Arc;

use axum::{
    extract::{Query, State},
    response::{Html, IntoResponse, Response},
};
use chrono::{Duration, Utc};
use duckdb::params_from_iter;
use duckdb::types::Value;
use serde::{Deserialize, Serialize};

use super::AppError;
use crate::logtype::windows::EVENTS;
use crate::state::AppState;

const TABLE: &str = "windows";
const BASE: &str = "/system/windows";

/// Failed logons of every kind: workstation and server (4625) and the domain
/// controller's Kerberos and NTLM checks (4771, 4776).
const LOGON_FAILURES: &str = "event = 'logon_failed'";

/// Changes worth reading one by one: accounts, groups, lockouts, cleared logs,
/// new services.
const CHANGES: &str = "event IN ('account', 'group', 'lockout', 'log_cleared', 'service')";

/// The `event` filter value for events that are none of EVENTS.
const OTHER: &str = "other";

// Columns the search box looks in. The raw line holds every field the agent
// sent; the country is the one thing added on arrival.
const SEARCH_COLUMNS: [&str; 2] = ["raw", "country"];

// Dashboard filter, parsed from the query string and re-serialized into links.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct Filter {
    /// One of EVENTS, or "other" for events that are none of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<String>,
    /// "failure": every failed logon — what the attack panels show.
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    /// The computer that logged the event.
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    range: Option<String>,
    /// Pinned window from clicking a timeline bar: UTC epoch seconds, half-open
    /// [from, to). When set it bounds the query instead of the range.
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    view: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<String>,
}

impl Filter {
    // Trim string fields, drop empties, and reject an unknown range (→ default).
    fn normalized(self) -> Filter {
        let clean = |o: Option<String>| o.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let range = clean(self.range).filter(|r| matches!(r.as_str(), "1h" | "24h" | "7d" | "30d" | "1y"));
        Filter {
            event: clean(self.event),
            outcome: clean(self.outcome).filter(|o| o == "failure"),
            host: clean(self.host),
            channel: clean(self.channel),
            id: self.id,
            user: clean(self.user),
            client: clean(self.client),
            reason: clean(self.reason),
            country: clean(self.country),
            range,
            from: self.from,
            to: self.to,
            view: clean(self.view),
            limit: self.limit,
            q: clean(self.q),
        }
    }

    // The pinned window, if a timeline bar was clicked.
    fn window(&self) -> Option<(i64, i64)> {
        match (self.from, self.to) {
            (Some(from), Some(to)) if to > from => Some((from, to)),
            _ => None,
        }
    }
    fn with_window(&self, from: i64, to: i64) -> Filter {
        Filter { from: Some(from), to: Some(to), ..self.clone() }
    }
    fn without_window(&self) -> Filter {
        Filter { from: None, to: None, ..self.clone() }
    }

    // Raw-view helpers: the toggle in and out, and the growing page size.
    fn view_key(&self) -> &str {
        self.view.as_deref().unwrap_or("")
    }
    fn raw_limit(&self) -> usize {
        self.limit
            .unwrap_or(super::rawview::PAGE)
            .clamp(super::rawview::PAGE, 20_000)
    }
    fn with_view(&self, v: &str) -> Filter {
        Filter { view: Some(v.to_string()), limit: None, ..self.clone() }
    }
    fn without_view(&self) -> Filter {
        Filter { view: None, limit: None, ..self.clone() }
    }
    fn with_limit(&self, n: usize) -> Filter {
        Filter { limit: Some(n), ..self.clone() }
    }

    // The active filter minus the search term, as form fields — so submitting
    // the search box keeps the range and any drill-down instead of dropping it.
    fn hidden_fields(&self) -> Vec<HiddenField> {
        // `view` and `limit` are dropped: the raw template emits its own view
        // field, and a fresh search should start at the first page.
        let without_q = Filter { q: None, view: None, limit: None, ..self.clone() };
        serde_urlencoded::to_string(&without_q)
            .ok()
            .and_then(|s| serde_urlencoded::from_str::<Vec<(String, String)>>(&s).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|(name, value)| HiddenField { name, value })
            .collect()
    }

    // Serialize back to a `<base>?...` URL (values percent-encoded by serde).
    fn href(&self) -> String {
        match serde_urlencoded::to_string(self) {
            Ok(q) if !q.is_empty() => format!("{BASE}?{q}"),
            _ => BASE.to_string(),
        }
    }

    fn with_event(&self, v: &str) -> Filter {
        Filter { event: Some(v.to_string()), ..self.clone() }
    }
    fn with_failures(&self) -> Filter {
        Filter { outcome: Some("failure".to_string()), ..self.clone() }
    }
    fn with_host(&self, v: &str) -> Filter {
        Filter { host: Some(v.to_string()), ..self.clone() }
    }
    fn with_channel(&self, v: &str) -> Filter {
        Filter { channel: Some(v.to_string()), ..self.clone() }
    }
    fn with_id(&self, v: i32) -> Filter {
        Filter { id: Some(v), ..self.clone() }
    }
    fn with_user(&self, v: &str) -> Filter {
        Filter { user: Some(v.to_string()), ..self.clone() }
    }
    fn with_client(&self, v: &str) -> Filter {
        Filter { client: Some(v.to_string()), ..self.clone() }
    }
    fn with_reason(&self, v: &str) -> Filter {
        Filter { reason: Some(v.to_string()), ..self.clone() }
    }
    fn with_country(&self, v: &str) -> Filter {
        Filter { country: Some(v.to_string()), ..self.clone() }
    }
    // Picking a range clears any pinned window — the two would contradict.
    fn with_range(&self, v: &str) -> Filter {
        Filter { range: Some(v.to_string()), from: None, to: None, ..self.clone() }
    }
    fn without_q(&self) -> Filter {
        Filter { q: None, ..self.clone() }
    }

    // Effective time range key (defaults to 24h).
    fn range_key(&self) -> &str {
        self.range.as_deref().unwrap_or("24h")
    }

    // SQL conditions + bound values for the active filter and time window.
    fn sql(&self) -> (Vec<String>, Vec<Value>) {
        let mut conds = Vec::new();
        let mut vals = Vec::new();
        match self.event.as_deref() {
            Some(OTHER) => conds.push("coalesce(event, '') = ''".to_string()),
            Some(v) => {
                conds.push("event = ?".to_string());
                vals.push(Value::Text(v.to_string()));
            }
            None => {}
        }
        if self.outcome.is_some() {
            conds.push(LOGON_FAILURES.to_string());
        }
        if let Some(id) = self.id {
            conds.push("event_id = ?".to_string());
            vals.push(Value::Int(id));
        }
        let mut eq = |column: &str, value: &Option<String>| {
            if let Some(v) = value {
                conds.push(format!("{column} = ?"));
                vals.push(Value::Text(v.clone()));
            }
        };
        eq("hostname", &self.host);
        eq("channel", &self.channel);
        eq("\"user\"", &self.user);
        eq("client", &self.client);
        if let Some(reason) = &self.reason {
            conds.push(format!("{LOGON_FAILURES} AND detail = ?"));
            vals.push(Value::Text(reason.clone()));
        }
        if let Some(country) = &self.country {
            conds.push("coalesce(nullif(country, ''), 'Unknown') = ?".to_string());
            vals.push(Value::Text(country.clone()));
        }
        if let Some(q) = &self.q {
            let ors: Vec<String> = SEARCH_COLUMNS.iter().map(|c| format!("{c} ILIKE ?")).collect();
            conds.push(format!("({})", ors.join(" OR ")));
            for _ in SEARCH_COLUMNS {
                vals.push(Value::Text(format!("%{q}%")));
            }
        }
        // A pinned window (a clicked timeline bar) bounds the query; the range
        // then only decides how the timeline is bucketed.
        match self.window() {
            Some((from, to)) => {
                let (cond, bounds) = super::window_sql(from, to);
                conds.push(cond);
                vals.extend(bounds.into_iter().map(Value::Text));
            }
            None => {
                let dur = match self.range_key() {
                    "1h" => Duration::hours(1),
                    "7d" => Duration::days(7),
                    "30d" => Duration::days(30),
                    "1y" => Duration::days(365),
                    _ => Duration::hours(24),
                };
                let cutoff = (Utc::now() - dur).format("%Y-%m-%d %H:%M:%S").to_string();
                conds.push("ts >= CAST(? AS TIMESTAMP)".to_string());
                vals.push(Value::Text(cutoff));
            }
        }
        (conds, vals)
    }
}

// Time-bucket SQL expression (matching timeline_series alignment) and a client
// granularity hint ("time"/"day"/"month") for browser-local formatting.
fn bucketing(range: &str) -> (&'static str, &'static str) {
    match range {
        "1h" => ("time_bucket(INTERVAL '5 minutes', ts)", "time"),
        "7d" => ("date_trunc('day', ts)", "day"),
        "30d" => ("date_trunc('day', ts)", "day"),
        "1y" => ("date_trunc('month', ts)", "month"),
        _ => ("date_trunc('hour', ts)", "time"),
    }
}

fn range_label(range: &str) -> &'static str {
    match range {
        "1h" => "last hour",
        "7d" => "last 7 days",
        "30d" => "last 30 days",
        "1y" => "last year",
        _ => "last 24 hours",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Kinds: the timeline's stacking. Each event belongs to one kind; ordered so
// failed logons sit at the foot of a bar, where they compare across buckets,
// and routine events on top.
// ─────────────────────────────────────────────────────────────────────────────
const KINDS: [(&str, &str, &str); 7] = [
    ("failed", "failed logons / lockouts", "k-failed"),
    ("alert", "logs cleared / services installed", "k-refused"),
    ("change", "account and group changes", "k-account"),
    ("admin", "admin logons / explicit credentials", "k-privilege"),
    ("login", "logons", "k-login"),
    ("process", "new processes", "k-process"),
    ("other", "other events", "k-other"),
];

/// SQL mapping a row to its kind, matching KINDS.
const KIND_SQL: &str = "CASE \
    WHEN event IN ('logon_failed', 'lockout') THEN 'failed' \
    WHEN event IN ('log_cleared', 'service') THEN 'alert' \
    WHEN event IN ('account', 'group') THEN 'change' \
    WHEN event IN ('privileged', 'logon_explicit') THEN 'admin' \
    WHEN event = 'logon_ok' THEN 'login' \
    WHEN event = 'process' THEN 'process' \
    ELSE 'other' END";

fn kind_of(event: &str) -> &'static str {
    match event {
        "logon_failed" | "lockout" => "failed",
        "log_cleared" | "service" => "alert",
        "account" | "group" => "change",
        "privileged" | "logon_explicit" => "admin",
        "logon_ok" => "login",
        "process" => "process",
        _ => "other",
    }
}

fn kind_rank(kind: &str) -> usize {
    KINDS.iter().position(|(k, _, _)| *k == kind).unwrap_or(KINDS.len())
}

fn kind_css(kind: &str) -> &'static str {
    KINDS.iter().find(|(k, _, _)| *k == kind).map(|(_, _, c)| *c).unwrap_or("k-other")
}

// Display name for an event value.
fn event_label(event: &str) -> &'static str {
    match event {
        "logon_failed" => "failed logon",
        "lockout" => "account locked out",
        "logon_ok" => "logon",
        "logon_explicit" => "explicit credentials",
        "privileged" => "admin logon",
        "account" => "account change",
        "group" => "group change",
        "log_cleared" => "log cleared",
        "service" => "service installed",
        "process" => "new process",
        _ => "other",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// logon_type_name(t)
// Windows' logon types by name.
// ─────────────────────────────────────────────────────────────────────────────
fn logon_type_name(t: Option<i32>) -> String {
    let name = match t {
        None => return String::new(),
        Some(0) => "System",
        Some(2) => "Console",
        Some(3) => "Network",
        Some(4) => "Batch",
        Some(5) => "Service",
        Some(7) => "Unlock",
        Some(8) => "Network (clear text)",
        Some(9) => "New credentials",
        Some(10) => "Remote Desktop",
        Some(11) => "Cached console",
        Some(12) => "Cached Remote Desktop",
        Some(13) => "Cached unlock",
        Some(n) => return format!("Type {n}"),
    };
    name.to_string()
}

// One option in the time-range selector.
#[derive(Serialize)]
struct RangeOpt {
    label: String,
    href: String,
    active: bool,
}

// One preserved filter value, rendered as a hidden input in the search form.
#[derive(Serialize)]
struct HiddenField {
    name: String,
    value: String,
}

// An active-filter pill: its label and the URL that removes just that filter.
#[derive(Serialize)]
struct Chip {
    label: String,
    remove: String,
}

// One bar in a chart/list. `href`, when non-empty, makes the row a drill-down
// link; `css` is an optional colour class; `note` is secondary text.
#[derive(Serialize)]
struct Bar {
    label: String,
    count: i64,
    pct: i64,
    css: String,
    href: String,
    note: String,
}

// One segment of a stacked timeline bar: a kind's share of that bucket.
#[derive(Serialize)]
struct Segment {
    label: String,
    count: i64,
    /// Percent of this bucket's total — the segment's share of the bar.
    share: i64,
    css: String,
}

// One bucket of the stacked timeline.
#[derive(Serialize)]
struct StackedBar {
    ts_epoch: i64,
    label: String,
    count: i64,
    /// Percent of the tallest bucket — the bar's height.
    pct: i64,
    href: String,
    segments: Vec<Segment>,
}

// One legend entry for the timeline.
#[derive(Serialize)]
struct LegendItem {
    label: &'static str,
    css: &'static str,
}

// Headline counters shown as KPI cards, each with the link that shows them.
#[derive(Serialize, Default)]
struct Kpis {
    events: i64,
    failed_logons: i64,
    attackers: i64,
    lockouts: i64,
    logons: i64,
    changes: i64,
    cleared: i64,
    failed_href: String,
    attackers_href: String,
    lockouts_href: String,
    logons_href: String,
    cleared_href: String,
}

// One row of the logons / changes / admin / process tables. Fields a table
// does not use stay empty.
#[derive(Serialize)]
struct EventRow {
    ts: String,
    host: String,
    host_href: String,
    user: String,
    user_href: String,
    domain: String,
    actor: String,
    logon_type: String,
    client: String,
    client_href: String,
    country: String,
    workstation: String,
    process: String,
    detail: String,
    event: String,
    /// Bootstrap badge colour for the event: "danger", "warning" or "".
    badge: &'static str,
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /system/windows  (?range= ?from= ?to= plus ?event= ?outcome= ?host=
// ?channel= ?id= ?user= ?client= ?reason= ?country= drill-down filters, ?q=
// search and ?view=raw|download)
// ─────────────────────────────────────────────────────────────────────────────
pub async fn dashboard(
    State(state): State<Arc<AppState>>,
    Query(filter): Query<Filter>,
) -> Result<Response, AppError> {
    render(&state, filter)
}

// ─────────────────────────────────────────────────────────────────────────────
// render(state, raw)
// Builds the Windows dashboard from live, range- and filter-bounded DuckDB
// aggregations, and renders windows.html.
// ─────────────────────────────────────────────────────────────────────────────
fn render(state: &Arc<AppState>, raw: Filter) -> Result<Response, AppError> {
    let filter = raw.normalized();
    let range = filter.range_key().to_string();
    let (conds, vals) = filter.sql();
    let where_clause = build_where(&conds);

    let (range_options, chips, window_chip) = furniture(&filter, &range);

    // Raw mode reuses this dashboard's WHERE clause, so the events listed are
    // exactly the ones the panels summarise. Handled before the database lock
    // is taken: rawview does its own locking.
    if matches!(filter.view_key(), "raw" | "download") {
        if filter.view_key() == "download" {
            return Ok(super::rawview::download(
                state,
                TABLE,
                &where_clause,
                &vals,
                super::rawview::filename(TABLE),
            ));
        }
        let mut ctx = tera::Context::new();
        ctx.insert("active", TABLE);
        ctx.insert("active_category", "system");
        super::chrome(&mut ctx, state);
        ctx.insert("type_label", "Windows");
        ctx.insert("base", BASE);
        ctx.insert("chips", &chips);
        ctx.insert("range_options", &range_options);
        ctx.insert("range_label", range_label(&range));
        ctx.insert("window", &window_chip);
        ctx.insert("has_filters", &(!chips.is_empty() || window_chip.is_some()));
        ctx.insert("search", &filter.q.clone().unwrap_or_default());
        ctx.insert("search_fields", &filter.hidden_fields());
        ctx.insert("search_placeholder", "Search events, accounts, addresses…");
        ctx.insert("raw_href", &filter.with_view("raw").href());
        ctx.insert("dashboard_href", &filter.without_view().href());
        ctx.insert(
            "more_href",
            &filter.with_limit(filter.raw_limit() + super::rawview::PAGE).href(),
        );
        ctx.insert("download_href", &filter.with_view("download").href());
        return Ok(super::rawview::render(
            state,
            ctx,
            TABLE,
            &where_clause,
            &vals,
            filter.raw_limit(),
        )?
        .into_response());
    }

    let conn = state.db.lock().expect("db mutex poisoned");

    // Any rows at all (ignoring range/filter) — decides the "no logs yet" state.
    let total_rows: i64 = {
        let mut stmt = conn.prepare(&format!("SELECT count(*) FROM {TABLE}"))?;
        let mut rows = stmt.query_map([], |r| r.get(0))?;
        rows.next().transpose()?.unwrap_or(0)
    };

    // Headline counters in a single pass.
    type Counters = (i64, i64, i64, i64, i64, i64, i64);
    let (events_n, failed_logons, attackers, lockouts, logons, changes, cleared): Counters = {
        let sql = format!(
            "SELECT count(*), \
             count(*) FILTER (WHERE {LOGON_FAILURES}), \
             count(DISTINCT client) FILTER (WHERE {LOGON_FAILURES} AND client <> ''), \
             count(*) FILTER (WHERE event = 'lockout'), \
             count(*) FILTER (WHERE event = 'logon_ok'), \
             count(*) FILTER (WHERE event IN ('account', 'group', 'log_cleared', 'service')), \
             count(*) FILTER (WHERE event = 'log_cleared') \
             FROM {TABLE} {where_clause}"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query_map(params_from_iter(vals.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })?;
        rows.next().transpose()?.unwrap_or((0, 0, 0, 0, 0, 0, 0))
    };
    let kpis = Kpis {
        events: events_n,
        failed_logons,
        attackers,
        lockouts,
        logons,
        changes,
        cleared,
        failed_href: filter.with_event("logon_failed").href(),
        attackers_href: filter.with_failures().href(),
        lockouts_href: filter.with_event("lockout").href(),
        logons_href: filter.with_event("logon_ok").href(),
        cleared_href: filter.with_event("log_cleared").href(),
    };

    // Every event over time, stacked by kind and zero-filled across the range.
    // Pinned to a window, the timeline buckets inside it, so a click zooms in.
    let (series, bucket_expr, tl_gran) = match filter.window() {
        Some((from, to)) => super::timeline_window(from, to),
        None => {
            let (expr, gran) = bucketing(&range);
            (super::timeline_series(&range), expr.to_string(), gran)
        }
    };
    let bucket_span = series
        .windows(2)
        .next()
        .map(|w| w[1].0 - w[0].0)
        .unwrap_or(60 * 60);
    // (bucket epoch, kind) → count.
    let counts: Vec<(i64, String, i64)> = {
        let sql = format!(
            "SELECT CAST(epoch({bucket_expr}) AS BIGINT), {KIND_SQL}, count(*) FROM {TABLE} \
             {where_clause} GROUP BY 1, 2"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map(params_from_iter(vals.iter()), |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    let bucket_total = |epoch: i64| -> i64 {
        counts.iter().filter(|(e, _, _)| *e == epoch).map(|(_, _, c)| c).sum()
    };
    let timeline_max = series.iter().map(|(e, _)| bucket_total(*e)).max().unwrap_or(0);
    let timeline: Vec<StackedBar> = series
        .into_iter()
        .map(|(epoch, label)| {
            let total = bucket_total(epoch);
            let mut segments: Vec<(usize, Segment)> = counts
                .iter()
                .filter(|(e, _, _)| *e == epoch)
                .map(|(_, kind, count)| {
                    let def = KINDS.iter().find(|(k, _, _)| k == kind);
                    (
                        kind_rank(kind),
                        Segment {
                            share: pct(*count, total),
                            count: *count,
                            css: kind_css(kind).to_string(),
                            label: def.map(|(_, l, _)| *l).unwrap_or("other").to_string(),
                        },
                    )
                })
                .collect();
            segments.sort_by_key(|(rank, _)| *rank);
            let end = match filter.window() {
                Some((_, to)) => (epoch + bucket_span).min(to),
                None => super::bucket_end(&range, epoch),
            };
            StackedBar {
                pct: pct(total, timeline_max),
                count: total,
                href: filter.with_window(epoch, end).href(),
                segments: segments.into_iter().map(|(_, s)| s).collect(),
                label,
                ts_epoch: epoch,
            }
        })
        .collect();
    let legend: Vec<LegendItem> = KINDS
        .iter()
        .map(|(_, label, css)| LegendItem { label, css })
        .collect();

    // The event split, clickable to filter, in EVENTS order with "other" last.
    let events: Vec<Bar> = {
        let sql = format!(
            "SELECT coalesce(nullif(event, ''), '{OTHER}'), count(*) FROM {TABLE} {where_clause} GROUP BY 1"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut pairs = stmt
            .query_map(params_from_iter(vals.iter()), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let rank = |e: &str| EVENTS.iter().position(|x| *x == e).unwrap_or(EVENTS.len());
        pairs.sort_by_key(|(e, _)| rank(e));
        let max = pairs.iter().map(|(_, c)| *c).max().unwrap_or(0);
        pairs
            .into_iter()
            .map(|(event, count)| Bar {
                pct: pct(count, max),
                count,
                css: kind_css(kind_of(&event)).to_string(),
                href: filter.with_event(&event).href(),
                label: event_label(&event).to_string(),
                note: String::new(),
            })
            .collect()
    };

    // Who is attacking: addresses behind failed logons, with their country.
    // The account and reason panels count every failure; the address, country
    // and map panels only those with an address — a console logon has none.
    let failures = scope(&where_clause, LOGON_FAILURES);
    let remote = scope(&failures, "client <> ''");
    let top_attackers: Vec<Bar> = {
        let sql = format!(
            "SELECT client, any_value(coalesce(nullif(country, ''), 'Unknown')), count(*) c \
             FROM {TABLE} {remote} \
             GROUP BY client ORDER BY c DESC, client LIMIT 10"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_from_iter(vals.iter()), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let max = rows.iter().map(|(_, _, c)| *c).max().unwrap_or(0);
        rows.into_iter()
            .map(|(client, country, count)| Bar {
                pct: pct(count, max),
                count,
                css: "k-failed".to_string(),
                href: filter.with_client(&client).href(),
                label: client,
                note: country,
            })
            .collect()
    };
    let top_usernames = top_n(&conn, "\"user\"", &failures, &vals, "k-failed", |l| filter.with_user(l).href())?;
    let top_reasons = top_n(&conn, "detail", &failures, &vals, "k-failed", |l| filter.with_reason(l).href())?;
    let top_countries = top_n(
        &conn,
        "coalesce(nullif(country, ''), 'Unknown')",
        &remote,
        &vals,
        "k-failed",
        |l| filter.with_country(l).href(),
    )?;
    let top_hosts = top_n(&conn, "hostname", &where_clause, &vals, "", |l| filter.with_host(l).href())?;
    let top_channels = top_n(&conn, "channel", &where_clause, &vals, "", |l| filter.with_channel(l).href())?;

    // The busiest event IDs, each with what Windows calls it.
    let top_ids: Vec<Bar> = {
        let scoped = scope(&where_clause, "event_id IS NOT NULL");
        let sql = format!(
            "SELECT event_id, coalesce(any_value(nullif(message, '')), ''), count(*) c \
             FROM {TABLE} {scoped} GROUP BY event_id ORDER BY c DESC, event_id LIMIT 10"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_from_iter(vals.iter()), |r| {
                Ok((r.get::<_, i32>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let max = rows.iter().map(|(_, _, c)| *c).max().unwrap_or(0);
        rows.into_iter()
            .map(|(id, message, count)| Bar {
                pct: pct(count, max),
                count,
                css: String::new(),
                href: filter.with_id(id).href(),
                label: id.to_string(),
                note: message,
            })
            .collect()
    };

    // The world map shows where failed logons come from.
    let country_rows = super::geomap::counts(&conn, TABLE, &remote, &vals)?;
    let map = super::geomap::build_counting(
        &country_rows,
        Some(&|name: &str| filter.with_country(name).href()),
        ("failed logon", "failed logons"),
    );

    let logon_rows = event_rows(&conn, &filter, &where_clause, &vals, "event = 'logon_ok'", 15)?;
    let change_rows = event_rows(&conn, &filter, &where_clause, &vals, CHANGES, 15)?;
    let admin_rows = event_rows(
        &conn,
        &filter,
        &where_clause,
        &vals,
        "event IN ('privileged', 'logon_explicit')",
        15,
    )?;
    let process_rows = event_rows(&conn, &filter, &where_clause, &vals, "event = 'process'", 15)?;

    let mut ctx = tera::Context::new();
    ctx.insert("active", TABLE);
    ctx.insert("active_category", "system");
    super::chrome(&mut ctx, state);
    ctx.insert("type_label", "Windows");
    ctx.insert("base", BASE);
    ctx.insert("kpis", &kpis);
    ctx.insert("timeline", &timeline);
    ctx.insert("timeline_max", &timeline_max);
    ctx.insert("timeline_mid", &(timeline_max / 2));
    ctx.insert("tl_gran", tl_gran);
    ctx.insert("legend", &legend);
    ctx.insert("events", &events);
    ctx.insert("top_attackers", &top_attackers);
    ctx.insert("top_usernames", &top_usernames);
    ctx.insert("top_reasons", &top_reasons);
    ctx.insert("top_countries", &top_countries);
    ctx.insert("top_hosts", &top_hosts);
    ctx.insert("top_channels", &top_channels);
    ctx.insert("top_ids", &top_ids);
    ctx.insert("logons", &logon_rows);
    ctx.insert("changes", &change_rows);
    ctx.insert("admin", &admin_rows);
    ctx.insert("processes", &process_rows);
    ctx.insert("map", &map);
    ctx.insert("map_title", "Failed logons by country");
    ctx.insert("map_unit", "failed logons");
    ctx.insert("chips", &chips);
    ctx.insert("range_options", &range_options);
    ctx.insert("range_label", range_label(&range));
    ctx.insert("window", &window_chip);
    ctx.insert("has_filters", &(!chips.is_empty() || window_chip.is_some()));
    ctx.insert("has_data", &(total_rows > 0));
    ctx.insert("search", &filter.q.clone().unwrap_or_default());
    ctx.insert("search_fields", &filter.hidden_fields());
    ctx.insert("search_placeholder", "Search events, accounts, addresses…");
    ctx.insert("raw_href", &filter.with_view("raw").href());
    Ok(Html(state.tera.render("windows.html", &ctx)?).into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// event_rows(conn, filter, where_clause, vals, only, limit)
// The newest `limit` events matching `only` within the filter, for the tables.
// Each computer, account and address links to its filter.
// ─────────────────────────────────────────────────────────────────────────────
fn event_rows(
    conn: &duckdb::Connection,
    filter: &Filter,
    where_clause: &str,
    vals: &[Value],
    only: &str,
    limit: usize,
) -> Result<Vec<EventRow>, AppError> {
    let scoped = scope(where_clause, only);
    let sql = format!(
        "SELECT strftime(ts, '%Y-%m-%d %H:%M:%S'), coalesce(hostname, ''), coalesce(\"user\", ''), \
         coalesce(domain, ''), coalesce(actor, ''), logon_type, coalesce(client, ''), \
         coalesce(nullif(country, ''), ''), coalesce(workstation, ''), coalesce(process, ''), \
         coalesce(detail, ''), coalesce(event, '') \
         FROM {TABLE} {scoped} ORDER BY ts DESC LIMIT {limit}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(vals.iter()), |r| {
            Ok(EventRow {
                ts: r.get(0)?,
                host: r.get(1)?,
                user: r.get(2)?,
                domain: r.get(3)?,
                actor: r.get(4)?,
                logon_type: logon_type_name(r.get::<_, Option<i32>>(5)?),
                client: r.get(6)?,
                country: r.get(7)?,
                workstation: r.get(8)?,
                process: r.get(9)?,
                detail: r.get(10)?,
                event: r.get(11)?,
                host_href: String::new(),
                user_href: String::new(),
                client_href: String::new(),
                badge: "",
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let link = |v: &str, f: &dyn Fn(&str) -> Filter| if v.is_empty() { String::new() } else { f(v).href() };
    Ok(rows
        .into_iter()
        .map(|r| EventRow {
            host_href: link(&r.host, &|v| filter.with_host(v)),
            user_href: link(&r.user, &|v| filter.with_user(v)),
            client_href: link(&r.client, &|v| filter.with_client(v)),
            badge: match r.event.as_str() {
                "log_cleared" | "service" => "danger",
                "lockout" => "warning",
                _ => "",
            },
            event: event_label(&r.event).to_string(),
            ..r
        })
        .collect())
}

// The furniture every view of this dashboard shares: the range selector and the
// chips for whatever filters are active. Pure functions of the filter, so the
// raw view can build them without touching the database.
fn furniture(filter: &Filter, range: &str) -> (Vec<RangeOpt>, Vec<Chip>, Option<super::WindowChip>) {
    let range_defs = [("1h", "Hour"), ("24h", "24 h"), ("7d", "Week"), ("30d", "Month"), ("1y", "Year")];
    let range_options: Vec<RangeOpt> = range_defs
        .iter()
        .map(|&(value, label)| RangeOpt {
            label: label.to_string(),
            href: filter.with_range(value).href(),
            active: range == value,
        })
        .collect();

    let mut chips: Vec<Chip> = Vec::new();
    let mut chip = |label: String, remove: Filter| {
        chips.push(Chip { label, remove: remove.href() });
    };
    if let Some(v) = &filter.event {
        chip(format!("Event: {}", event_label(v)), Filter { event: None, ..filter.clone() });
    }
    if filter.outcome.is_some() {
        chip("Failed logons".to_string(), Filter { outcome: None, ..filter.clone() });
    }
    if let Some(v) = &filter.host {
        chip(format!("Computer: {v}"), Filter { host: None, ..filter.clone() });
    }
    if let Some(v) = &filter.channel {
        chip(format!("Channel: {v}"), Filter { channel: None, ..filter.clone() });
    }
    if let Some(v) = filter.id {
        chip(format!("Event ID: {v}"), Filter { id: None, ..filter.clone() });
    }
    if let Some(v) = &filter.user {
        chip(format!("Account: {v}"), Filter { user: None, ..filter.clone() });
    }
    if let Some(v) = &filter.client {
        chip(format!("Client: {v}"), Filter { client: None, ..filter.clone() });
    }
    if let Some(v) = &filter.reason {
        chip(format!("Reason: {v}"), Filter { reason: None, ..filter.clone() });
    }
    if let Some(v) = &filter.country {
        chip(format!("Country: {v}"), Filter { country: None, ..filter.clone() });
    }
    if let Some(q) = &filter.q {
        chip(format!("Search: {q}"), filter.without_q());
    }
    // The pinned window is a chip of its own: it carries the bucket's epochs so
    // the page can restate them in the reader's timezone.
    let window_chip = filter.window().map(|(from, to)| super::WindowChip {
        from,
        to,
        label: super::window_label(from, to),
        remove: filter.without_window().href(),
    });

    (range_options, chips, window_chip)
}

// Runs a "top N by count" query for `column` over the bounded set, turning each
// row into a clickable Bar via `href_for(label)`.
fn top_n(
    conn: &duckdb::Connection,
    column: &str,
    where_clause: &str,
    vals: &[Value],
    css: &str,
    href_for: impl Fn(&str) -> String,
) -> Result<Vec<Bar>, AppError> {
    // Rows with no value for this dimension are excluded rather than shown as
    // an empty label.
    let scoped = scope(where_clause, &format!("{column} IS NOT NULL AND {column} <> ''"));
    let sql = format!(
        "SELECT {column}, count(*) c FROM {TABLE} {scoped} \
         GROUP BY {column} ORDER BY c DESC, {column} LIMIT 10"
    );
    let mut stmt = conn.prepare(&sql)?;
    let pairs = stmt
        .query_map(params_from_iter(vals.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let max = pairs.iter().map(|(_, c)| *c).max().unwrap_or(0);
    Ok(pairs
        .into_iter()
        .map(|(label, count)| Bar {
            pct: pct(count, max),
            count,
            href: href_for(&label),
            css: css.to_string(),
            label,
            note: String::new(),
        })
        .collect())
}

// Adds one more condition to a WHERE clause without disturbing the bound values.
fn scope(where_clause: &str, extra: &str) -> String {
    if where_clause.is_empty() {
        format!("WHERE {extra}")
    } else {
        format!("{where_clause} AND {extra}")
    }
}

fn build_where(conds: &[String]) -> String {
    if conds.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conds.join(" AND "))
    }
}

fn pct(count: i64, max: i64) -> i64 {
    if max <= 0 {
        0
    } else {
        (count * 100 / max).clamp(0, 100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_event_has_a_kind_and_a_label() {
        for e in EVENTS {
            assert_ne!(kind_of(e), "other", "{e} should not fall into other");
            assert_ne!(event_label(e), "other", "{e} needs a label");
            assert!(KIND_SQL.contains(&format!("'{e}'")), "{e} missing from KIND_SQL");
        }
        assert_eq!(kind_of(""), "other");
    }

    #[test]
    fn the_other_filter_matches_events_outside_the_list() {
        let f = Filter { event: Some(OTHER.into()), ..Default::default() }.normalized();
        let (conds, vals) = f.sql();
        assert!(conds.iter().any(|c| c == "coalesce(event, '') = ''"));
        // Only the range cutoff is bound — "other" is not a value.
        assert_eq!(vals.len(), 1);
    }

    #[test]
    fn filters_bind_their_values_and_reject_the_rest() {
        let f = Filter::default().with_id(4625).with_reason("Wrong password").normalized();
        let (conds, vals) = f.sql();
        assert!(conds.iter().any(|c| c == "event_id = ?"));
        assert!(conds.iter().any(|c| c.ends_with("detail = ?") && c.contains("logon_failed")));
        assert!(matches!(vals[0], Value::Int(4625)));
        assert_eq!(f.href(), "/system/windows?id=4625&reason=Wrong+password");
        // Anything but "failure" is dropped rather than trusted into SQL.
        let bogus = Filter { outcome: Some("x' OR 1=1".into()), ..Default::default() }.normalized();
        assert!(bogus.outcome.is_none());
    }
}

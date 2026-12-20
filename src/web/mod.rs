// =============================================================================
// web/mod.rs — Axum web server (UI + JSON)
//
// Builds and serves the EasyLog web app. Provides the home page, the log-source
// management UI (list / add / remove sources, backed by DuckDB), and a temporary
// GET /apache/recent JSON endpoint for verifying ingestion. Pages are rendered
// with Tera (templates/). Per-type dashboards arrive in a later stage.
// =============================================================================

use std::sync::Arc;

use std::sync::atomic::Ordering;

use chrono::{Datelike, Duration, NaiveDate, Timelike, Utc};

use std::net::SocketAddr;

use axum::{
    Form, Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::Uri,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::auth;
use crate::logging::audit::{self, Actor};
use crate::sources::{self, Source};
use crate::state::{AppState, WebState};

mod apache;
mod caddy;
mod cisco_asa;
mod easywaf;
mod linux;
mod windows;
mod firewall;
mod general;
mod geomap;
mod haproxy;
mod nginx;
mod panos;
mod proxy;
mod rawview;
mod traefik;
mod unifi;
mod unifi_threats;
mod users;

/// The session cookie: a random token, looked up in the session store.
const COOKIE: &str = "easylog_session";
/// The cookie sessions used before 1.0 (a signed username). It no longer signs
/// anyone in, and is removed at the next sign-in.
const LEGACY_COOKIE: &str = "session";
/// The largest form body accepted behind sign-in. EasyLog's forms are a few
/// fields; this only bounds what is read to check the CSRF token.
const MAX_FORM_BYTES: usize = 64 * 1024;
/// How long a failed sign-in waits before answering, to slow guessing.
const FAILURE_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

tokio::task_local! {
    // The session of the request being handled, set by require_auth for every
    // page behind sign-in. Read through chrome() and actor().
    static CURRENT: auth::Session;
}

// Web assets compiled into the binary so the UI is served with no static/
// directory on disk (single self-contained binary).
const BOOTSTRAP_CSS: &[u8] = include_bytes!("../../static/bootstrap.min.css");
const BOOTSTRAP_JS: &[u8] = include_bytes!("../../static/bootstrap.bundle.min.js");
const ICONS_CSS: &[u8] = include_bytes!("../../static/bootstrap-icons.css");
const ICONS_FONT: &[u8] = include_bytes!("../../static/fonts/bootstrap-icons.woff2");
const FAVICON: &[u8] = include_bytes!("../../static/favicon.svg");

// ─────────────────────────────────────────────────────────────────────────────
// serve(state)
// Binds the web port and serves the Axum app until the process is terminated.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn serve(state: Arc<AppState>) -> anyhow::Result<()> {
    let port = state.config.web_port;
    let bind = state.config.web_bind.trim().to_string();

    // Routes that require an authenticated session. Dashboards live under their
    // navigation category (/web/apache, later /firewall/…); the old flat paths
    // redirect so existing bookmarks and shared filter links keep working.
    // Admin-only pages: sources and accounts. require_admin runs inside
    // require_auth, which wraps everything below.
    let admin = Router::new()
        .route("/sources", get(sources_page).post(add_source))
        .route("/sources/delete", post(delete_source))
        .route("/users", get(users::page))
        .route("/users/add", post(users::add))
        .route("/users/role", post(users::set_role))
        .route("/users/password", post(users::reset_password))
        .route("/users/disable", post(users::disable))
        .route("/users/enable", post(users::enable))
        .route("/users/delete", post(users::delete))
        .route_layer(middleware::from_fn(require_admin));

    let protected = Router::new()
        .route("/", get(home))
        .route("/account", get(users::account_page))
        .route("/account/password", post(users::change_own_password))
        .route("/logout", post(logout))
        .route("/web/apache", get(apache::dashboard))
        .route("/web/apache/recent", get(apache_recent))
        .route("/web/nginx", get(nginx::dashboard))
        .route("/web/traefik", get(traefik::dashboard))
        .route("/web/caddy", get(caddy::dashboard))
        .route("/web/haproxy", get(haproxy::dashboard))
        .route("/firewall/cisco_asa", get(cisco_asa::dashboard))
        .route("/firewall/panos", get(panos::dashboard))
        .route("/firewall/unifi", get(unifi::dashboard))
        .route("/firewall/unifi/threats", get(unifi_threats::dashboard))
        .route("/waf/easywaf", get(easywaf::dashboard))
        .route("/system/linux", get(linux::dashboard))
        .route("/system/windows", get(windows::dashboard))
        .route("/general/syslog", get(general::dashboard))
        .route("/apache", get(|uri: Uri| moved(uri, "/web/apache")))
        .route("/apache/recent", get(|uri: Uri| moved(uri, "/web/apache/recent")))
        .route("/nginx", get(|uri: Uri| moved(uri, "/web/nginx")))
        .route("/traefik", get(|uri: Uri| moved(uri, "/web/traefik")))
        .merge(admin)
        .route_layer(middleware::from_fn_with_state(
            WebState(state.clone()),
            require_auth,
        ));

    // Public routes: auth pages, health probe, and the embedded assets needed to
    // render the login/setup pages.
    let app = Router::new()
        .route("/login", get(login_page).post(login_submit))
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/health", get(health))
        .route("/favicon.ico", get(favicon))
        .route("/static/{*path}", get(static_asset))
        .merge(protected)
        .layer(middleware::from_fn(security_headers))
        .with_state(WebState(state));

    let listener = TcpListener::bind((bind.as_str(), port))
        .await
        .map_err(|e| anyhow::anyhow!("binding the web UI to {bind}:{port}: {e}"))?;
    tracing::info!("EasyLog web listening on {bind}:{port}");
    // into_make_service_with_connect_info exposes the peer address, which the
    // audit log records alongside each action.
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// security_headers — middleware on every response
// Tells the browser not to show EasyLog inside another site's frame (so no
// page can trick a signed-in user into clicking EasyLog's buttons), not to
// guess content types, and not to send EasyLog URLs — which carry filters and
// searches — to other sites. Pages, unlike the built-in assets, are never
// cached, so they can't be read back from the browser after signing out.
// ─────────────────────────────────────────────────────────────────────────────
async fn security_headers(req: Request, next: Next) -> Response {
    let cacheable = req.uri().path().starts_with("/static/") || req.uri().path() == "/favicon.ico";
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("frame-ancestors 'none'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    if !cacheable {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /health
// Liveness probe — returns 200 "ok".
// ─────────────────────────────────────────────────────────────────────────────
async fn health() -> &'static str {
    "ok"
}

// Permanent redirect from a dashboard's old flat path to its category-scoped
// one, carrying the query string over so drill-down filters survive the move.
async fn moved(uri: Uri, target: &'static str) -> Redirect {
    match uri.query() {
        Some(q) if !q.is_empty() => Redirect::permanent(&format!("{target}?{q}")),
        _ => Redirect::permanent(target),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /static/{*path}
// Serves a compiled-in web asset by path with the right content type; 404 for
// anything not embedded.
// ─────────────────────────────────────────────────────────────────────────────
async fn static_asset(Path(path): Path<String>) -> Response {
    let (bytes, ctype): (&'static [u8], &str) = match path.as_str() {
        "bootstrap.min.css" => (BOOTSTRAP_CSS, "text/css; charset=utf-8"),
        "bootstrap.bundle.min.js" => (BOOTSTRAP_JS, "text/javascript; charset=utf-8"),
        "bootstrap-icons.css" => (ICONS_CSS, "text/css; charset=utf-8"),
        "fonts/bootstrap-icons.woff2" => (ICONS_FONT, "font/woff2"),
        "favicon.svg" => (FAVICON, "image/svg+xml"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, ctype)], bytes).into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /favicon.ico
// Serves the embedded SVG favicon (the navbar's bi-stack mark) for browsers that
// request /favicon.ico directly rather than honouring the <link rel="icon">.
// ─────────────────────────────────────────────────────────────────────────────
async fn favicon() -> Response {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON).into_response()
}


/// The pinned-window chip. Carries the epochs as well as a UTC label so the page
/// can restate it in the reader's timezone, like the timeline's own labels.
#[derive(Serialize)]
pub(crate) struct WindowChip {
    pub from: i64,
    pub to: i64,
    pub label: String,
    pub remove: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// bucket_end(range, start)
// The exclusive end of a timeline bucket that starts at `start`, for the given
// range — the window a dashboard is pinned to when that bar is clicked. Months
// vary in length, so the year view's buckets are advanced by calendar month
// rather than a fixed number of seconds.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn bucket_end(range: &str, start: i64) -> i64 {
    match range {
        "1h" => start + 5 * 60,
        "7d" | "30d" => start + 24 * 60 * 60,
        "1y" => {
            let t = chrono::DateTime::from_timestamp(start, 0)
                .unwrap_or_default()
                .naive_utc();
            let (mut y, mut m) = (t.year(), t.month());
            if m == 12 {
                y += 1;
                m = 1;
            } else {
                m += 1;
            }
            NaiveDate::from_ymd_opt(y, m, 1)
                .and_then(|d| d.and_hms_opt(0, 0, 0))
                .map(|d| d.and_utc().timestamp())
                .unwrap_or(start + 30 * 24 * 60 * 60)
        }
        _ => start + 60 * 60, // 24h view: hourly buckets
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// timeline_window(from, to)
// Buckets for a dashboard pinned to an explicit window: the zero-fillable series
// (bucket epoch, fallback label), the DuckDB expression that produces the same
// boundaries, and the client granularity hint. The bucket size is chosen to give
// roughly a dozen to thirty bars however wide the window is, so clicking into an
// hour shows the minutes inside it rather than one lone bar.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn timeline_window(from: i64, to: i64) -> (Vec<(i64, String)>, String, &'static str) {
    let span = (to - from).max(60);
    // (bucket seconds, SQL, granularity hint, label format)
    let (secs, sql, gran, fmt): (i64, String, &'static str, &'static str) = match span {
        s if s <= 20 * 60 => (60, "time_bucket(INTERVAL '1 minute', ts)".into(), "time", "%H:%M"),
        s if s <= 3 * 60 * 60 => (5 * 60, "time_bucket(INTERVAL '5 minutes', ts)".into(), "time", "%H:%M"),
        s if s <= 12 * 60 * 60 => (15 * 60, "time_bucket(INTERVAL '15 minutes', ts)".into(), "time", "%H:%M"),
        s if s <= 3 * 24 * 60 * 60 => (60 * 60, "date_trunc('hour', ts)".into(), "time", "%H:%M"),
        s if s <= 90 * 24 * 60 * 60 => (24 * 60 * 60, "date_trunc('day', ts)".into(), "day", "%m-%d"),
        _ => (30 * 24 * 60 * 60, "date_trunc('month', ts)".into(), "month", "%Y-%m"),
    };

    // Align to the bucket grid so the series matches what DuckDB groups by.
    let start = from - from.rem_euclid(secs);
    let mut series = Vec::new();
    let mut at = start;
    while at < to && series.len() < 200 {
        let label = chrono::DateTime::from_timestamp(at, 0)
            .map(|t| t.naive_utc().format(fmt).to_string())
            .unwrap_or_default();
        series.push((at, label));
        at += secs;
    }
    (series, sql, gran)
}

// ─────────────────────────────────────────────────────────────────────────────
// window_sql(from, to)
// SQL condition + bound values pinning a query to [from, to), as UTC strings so
// no timestamptz arithmetic (and therefore no ICU extension) is involved.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn window_sql(from: i64, to: i64) -> (String, Vec<String>) {
    // The window comes from the URL: a time outside what a timestamp can hold
    // is clamped, so a hand-edited link can't make the query fail.
    let fmt = |epoch: i64| {
        chrono::DateTime::from_timestamp(epoch.clamp(0, MAX_EPOCH), 0)
            .map(|t| t.naive_utc().format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default()
    };
    (
        "ts >= CAST(? AS TIMESTAMP) AND ts < CAST(? AS TIMESTAMP)".to_string(),
        vec![fmt(from), fmt(to)],
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// search_sql(columns, q)
// The condition for a dashboard's free-text search: the term appears, in any
// case, in any of `columns`, with the term bound once per column (never
// interpolated). A plain substring test: `%` and `_` are ordinary characters,
// not wildcards, and it is several times faster than ILIKE, which matters
// because every panel of the page repeats it.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn search_sql(columns: &[&str], q: &str) -> (String, Vec<String>) {
    let ors: Vec<String> = columns.iter().map(|c| format!("contains(lower({c}), ?)")).collect();
    let term = q.to_lowercase();
    (format!("({})", ors.join(" OR ")), vec![term; columns.len()])
}

// The last second of year 9999: the latest a pinned window can reach.
const MAX_EPOCH: i64 = 253_402_300_799;

// ─────────────────────────────────────────────────────────────────────────────
// window_label(from, to)
// Human label for the pinned-window chip, in UTC. The page rewrites it to the
// reader's timezone (see base.html), matching the timeline's own labels.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn window_label(from: i64, to: i64) -> String {
    let at = |epoch: i64, fmt: &str| {
        chrono::DateTime::from_timestamp(epoch, 0)
            .map(|t| t.naive_utc().format(fmt).to_string())
            .unwrap_or_default()
    };
    let span = to - from;
    if span >= 24 * 60 * 60 {
        format!("{} → {}", at(from, "%Y-%m-%d %H:%M"), at(to, "%Y-%m-%d %H:%M"))
    } else {
        format!("{} {}–{}", at(from, "%Y-%m-%d"), at(from, "%H:%M"), at(to, "%H:%M"))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// timeline_series(range)
// Returns the full, zero-fillable list of timeline buckets for a range as
// (UTC epoch, fallback label), aligned to the same boundaries DuckDB's bucketing
// produces. Dashboards left-join their per-bucket counts onto this so the chart
// always spans the whole window even where there's no data:
//   1h → 12×5min, 24h → 24×hour, 7d → 7×day, 30d → 30×day, 1y → 12×month.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn timeline_series(range: &str) -> Vec<(i64, String)> {
    let now = Utc::now().naive_utc();
    let mut out: Vec<(i64, String)> = Vec::new();
    match range {
        "1h" => {
            let m = now.minute() - now.minute() % 5;
            let end = now.with_minute(m).unwrap().with_second(0).unwrap().with_nanosecond(0).unwrap();
            for i in (0..12).rev() {
                let t = end - Duration::minutes(5 * i);
                out.push((t.and_utc().timestamp(), t.format("%H:%M").to_string()));
            }
        }
        "7d" | "30d" => {
            let days: i64 = if range == "7d" { 7 } else { 30 };
            let end = now.date().and_hms_opt(0, 0, 0).unwrap();
            for i in (0..days).rev() {
                let t = end - Duration::days(i);
                out.push((t.and_utc().timestamp(), t.format("%m-%d").to_string()));
            }
        }
        "1y" => {
            let (mut y, mut m) = (now.year(), now.month());
            let mut months = Vec::new();
            for _ in 0..12 {
                months.push((y, m));
                if m == 1 {
                    y -= 1;
                    m = 12;
                } else {
                    m -= 1;
                }
            }
            months.reverse();
            for (yy, mm) in months {
                let t = NaiveDate::from_ymd_opt(yy, mm, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
                out.push((t.and_utc().timestamp(), t.format("%Y-%m").to_string()));
            }
        }
        _ => {
            // 24h: 24 hourly buckets ending at the current hour.
            let end = now.with_minute(0).unwrap().with_second(0).unwrap().with_nanosecond(0).unwrap();
            for i in (0..24).rev() {
                let t = end - Duration::hours(i);
                out.push((t.and_utc().timestamp(), t.format("%H:%M").to_string()));
            }
        }
    }
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// require_auth — middleware guarding the protected routes
// Redirects to /setup until the first account exists, then to /login unless
// the cookie names a live session. Every POST must carry that session's CSRF
// token. The session is then available to the handler through CURRENT.
// ─────────────────────────────────────────────────────────────────────────────
async fn require_auth(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    req: Request,
    next: Next,
) -> Response {
    if state.needs_setup.load(Ordering::Relaxed) {
        return Redirect::to("/setup").into_response();
    }
    let Some(session) = jar.get(COOKIE).and_then(|c| state.sessions.get(c.value())) else {
        return Redirect::to("/login").into_response();
    };
    let req = if req.method() == Method::POST {
        match csrf_checked(req, &session.csrf).await {
            Ok(req) => req,
            Err(refused) => return refused.into_response(),
        }
    } else {
        req
    };
    CURRENT.scope(session, next.run(req)).await
}

// ─────────────────────────────────────────────────────────────────────────────
// require_admin — middleware for the admin-only pages
// Runs inside require_auth: refuses a signed-in viewer. The menu hides these
// pages from viewers; this is what actually keeps them out.
// ─────────────────────────────────────────────────────────────────────────────
async fn require_admin(req: Request, next: Next) -> Response {
    if CURRENT.try_with(|s| s.role) == Ok(auth::Role::Admin) {
        next.run(req).await
    } else {
        (StatusCode::FORBIDDEN, "Only an admin can open this page.").into_response()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// csrf_checked(req, expected)
// Reads a form body (up to MAX_FORM_BYTES), refuses it unless its `csrf` field
// is the session's token, and hands back the request with the body restored
// for the handler. Another site can make a browser submit a form here, but it
// can't read the token to put in it.
// ─────────────────────────────────────────────────────────────────────────────
async fn csrf_checked(req: Request, expected: &str) -> Result<Request, (StatusCode, &'static str)> {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, MAX_FORM_BYTES)
        .await
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "Form too large."))?;
    let sent = serde_urlencoded::from_bytes::<Vec<(String, String)>>(&bytes)
        .ok()
        .and_then(|fields| fields.into_iter().find(|(k, _)| k == "csrf").map(|(_, v)| v));
    if !sent.is_some_and(|token| auth::same_secret(&token, expected)) {
        return Err((
            StatusCode::FORBIDDEN,
            "This form has expired or didn't come from EasyLog. Go back, reload the page and try again.",
        ));
    }
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

// ─────────────────────────────────────────────────────────────────────────────
// chrome(ctx, state)
// What every signed-in page shares: the navigation, who is signed in and
// whether they are an admin (the menu shows Sources and Users only to admins),
// and the CSRF token its forms send back.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn chrome(ctx: &mut tera::Context, state: &AppState) {
    ctx.insert("nav", &state.nav);
    if let Ok((user, role, csrf)) = CURRENT.try_with(|s| (s.username.clone(), s.role, s.csrf.clone())) {
        ctx.insert("current_user", &user);
        ctx.insert("is_admin", &(role == auth::Role::Admin));
        ctx.insert("csrf", &csrf);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// blocking(f)
// Runs a page's database work on a blocking thread, with the signed-in session
// still available to it (CURRENT is task-local, so it is carried over). The
// async threads also receive syslog and serve every other request; a slow query
// held on one of them used to stall the whole server.
// ─────────────────────────────────────────────────────────────────────────────
async fn blocking<T, F>(f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
{
    let session = CURRENT.try_with(|s| s.clone()).ok();
    tokio::task::spawn_blocking(move || match session {
        Some(s) => CURRENT.sync_scope(s, f),
        None => f(),
    })
    .await?
}

// The account behind a request, for the audit log: the signed-in user, or "-"
// when there is no session yet (sign-in, first-run setup).
fn actor(addr: SocketAddr) -> Actor {
    let name = CURRENT.try_with(|s| s.username.clone()).unwrap_or_default();
    Actor::new(name, addr.ip().to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// session_cookie(token, secure)
// Builds the session cookie carrying a session token (an empty token builds
// the one sign-out removes). `secure` limits it to HTTPS. It expires with the
// session, so the browser drops it too.
// ─────────────────────────────────────────────────────────────────────────────
fn session_cookie(token: String, secure: bool) -> Cookie<'static> {
    Cookie::build((COOKIE, token))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time::Duration::hours(auth::SESSION_HOURS))
        .build()
}

// The pre-1.0 cookie, built to be removed. Secure like the session cookie.
fn legacy_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((LEGACY_COOKIE, "")).path("/").secure(secure).build()
}

// ─────────────────────────────────────────────────────────────────────────────
// is_https(force, headers)
// Whether the session cookie should be Secure: forced by the `secure_cookies`
// setting, or because a TLS-terminating reverse proxy reports the browser came
// in over HTTPS (first X-Forwarded-Proto value). EasyLog itself serves plain
// HTTP, so without either a Secure cookie would never come back and nobody
// could sign in. A forged header only affects the forger's own cookie.
// ─────────────────────────────────────────────────────────────────────────────
fn is_https(force: bool, headers: &HeaderMap) -> bool {
    force
        || headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /login  — sign-in form (redirects to /setup on first run).
// ─────────────────────────────────────────────────────────────────────────────
async fn login_page(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    if state.needs_setup.load(Ordering::Relaxed) {
        return Ok(Redirect::to("/setup").into_response());
    }
    Ok(Html(state.tera.render("login.html", &tera::Context::new())?).into_response())
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /login — check the password; on success start a session.
// Throttled per address and account (auth::Throttle). The password is checked
// with the database lock released, and a failure waits FAILURE_DELAY before
// answering.
// ─────────────────────────────────────────────────────────────────────────────
async fn login_submit(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Result<Response, AppError> {
    let username = form.username.trim().to_string();
    let ip = addr.ip().to_string();
    let who = Actor::new(username.clone(), ip.clone());
    let refuse = |msg: String| -> Result<Response, AppError> {
        let mut ctx = tera::Context::new();
        ctx.insert("error", &msg);
        Ok(Html(state.tera.render("login.html", &ctx)?).into_response())
    };

    // Counts this attempt before the password is checked (see auth::Throttle).
    if let Some(wait) = state.throttle.attempt(&ip, &username) {
        audit::record("login.blocked", &who, "too many failed sign-ins");
        let minutes = wait.as_secs().div_ceil(60).max(1);
        let plural = if minutes == 1 { "" } else { "s" };
        return refuse(format!("Too many failed sign-ins. Try again in {minutes} minute{plural}."));
    }

    let account = {
        let conn = state.db.lock().expect("db mutex poisoned");
        auth::account(&conn, &username)?
    };
    let hash = account.as_ref().map(|a| a.password_hash.clone());
    let password = form.password;
    let ok = auth::verify(hash, password).await?;
    if !ok {
        // Failed attempts are the ones worth having a record of.
        audit::record("login.failure", &who, "invalid username or password");
        tokio::time::sleep(FAILURE_DELAY).await;
        return refuse("Invalid username or password.".to_string());
    }

    state.throttle.succeeded(&ip, &username);
    // The password was right, so saying the account is disabled tells nobody
    // anything they didn't know.
    let Some(account) = account.filter(|a| !a.disabled) else {
        audit::record("login.refused", &who, "account disabled");
        return refuse("This account is disabled. Ask an admin to enable it.".to_string());
    };
    let (token, _) = {
        let conn = state.db.lock().expect("db mutex poisoned");
        state.sessions.create(&conn, &username, account.role)?
    };
    audit::record("login.success", &who, "signed in");
    let secure = is_https(state.config.secure_cookies, &headers);
    let jar = jar.remove(legacy_cookie(secure)).add(session_cookie(token, secure));
    Ok((jar, Redirect::to("/")).into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /setup — first-run admin creation (refuses once an admin exists).
// ─────────────────────────────────────────────────────────────────────────────
async fn setup_page(State(state): State<Arc<AppState>>) -> Result<Response, AppError> {
    if !state.needs_setup.load(Ordering::Relaxed) {
        return Ok(Redirect::to("/login").into_response());
    }
    let mut ctx = tera::Context::new();
    ctx.insert("min_password", &auth::MIN_PASSWORD);
    Ok(Html(state.tera.render("setup.html", &ctx)?).into_response())
}

#[derive(Deserialize)]
struct SetupForm {
    username: String,
    password: String,
    confirm: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /setup — create the first admin, then sign them in. No-op once an
// account exists. The password is hashed with the database lock released.
// ─────────────────────────────────────────────────────────────────────────────
async fn setup_submit(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<SetupForm>,
) -> Result<Response, AppError> {
    if !state.needs_setup.load(Ordering::Relaxed) {
        return Ok(Redirect::to("/login").into_response());
    }
    let render_err = |msg: &str| -> Result<Response, AppError> {
        let mut ctx = tera::Context::new();
        ctx.insert("error", msg);
        ctx.insert("min_password", &auth::MIN_PASSWORD);
        Ok(Html(state.tera.render("setup.html", &ctx)?).into_response())
    };
    let username = form.username.trim().to_string();
    if username.is_empty() {
        return render_err("Username is required.");
    }
    if form.password != form.confirm {
        return render_err("Passwords do not match.");
    }
    if let Err(e) = auth::check_new_password(&form.password) {
        return render_err(&format!("{}.", capitalized(&e.to_string())));
    }
    let password = form.password;
    let hash = auth::hash_new(password).await?;

    let created = {
        let conn = state.db.lock().expect("db mutex poisoned");
        auth::create_first_admin(&conn, &username, &hash)
            .and_then(|()| state.sessions.create(&conn, &username, auth::Role::Admin))
    };
    match created {
        Ok((token, _)) => {
            state.needs_setup.store(false, Ordering::Relaxed);
            let who = Actor::new(username, addr.ip().to_string());
            audit::record("admin.create", &who, "first-run administrator created");
            let secure = is_https(state.config.secure_cookies, &headers);
            let jar = jar.remove(legacy_cookie(secure)).add(session_cookie(token, secure));
            Ok((jar, Redirect::to("/")).into_response())
        }
        Err(e) => render_err(&format!("{}.", capitalized(&e.to_string()))),
    }
}

// An error message as a sentence: its first letter capitalised.
fn capitalized(msg: &str) -> String {
    let mut chars = msg.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /logout — end this session and clear its cookie. Behind sign-in, so it
// needs the CSRF token: another site can't sign a user out.
// ─────────────────────────────────────────────────────────────────────────────
async fn logout(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<Response, AppError> {
    if let Some(cookie) = jar.get(COOKIE) {
        let conn = state.db.lock().expect("db mutex poisoned");
        state.sessions.end(&conn, cookie.value())?;
    }
    audit::record("logout", &actor(addr), "signed out");
    // Same attributes as the cookie being cleared, so the browser matches it.
    let secure = is_https(state.config.secure_cookies, &headers);
    Ok((jar.remove(session_cookie(String::new(), secure)), Redirect::to("/login")).into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /
// Home page — short intro plus source/log-type counts.
// ─────────────────────────────────────────────────────────────────────────────
async fn home(State(state): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    blocking(move || home_page(state)).await
}

// The home page itself, on a blocking thread.
fn home_page(state: Arc<AppState>) -> Result<Html<String>, AppError> {
    let cutoff = (Utc::now() - Duration::hours(24))
        .naive_utc()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();

    let mut total: i64 = 0;
    let mut last24: i64 = 0;
    let mut by_type: Vec<(String, i64)> = Vec::new();
    let mut by_ip: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    // Keyed by (ISO-2 code, display name) — the code shades the map, the name
    // labels the pie. The code is empty for private/unknown addresses.
    let mut by_country: std::collections::HashMap<(String, String), i64> =
        std::collections::HashMap::new();
    let mut country_codes: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Every log type's table has source_ip, ts, country and country_code, so the
    // overview reads them as one union rather than querying each table
    // separately: three scans total instead of four per registered type, which
    // matters as vendors are added.
    let union_sql = overview_union(&state.registry);

    {
        let conn = state.reader.get();

        // Totals and the last-24h count, per type, in one pass.
        let mut s = conn.prepare(&format!(
            "SELECT log_type, count(*), count(*) FILTER (WHERE ts >= CAST(? AS TIMESTAMP)) \
             FROM ({union_sql}) GROUP BY log_type"
        ))?;
        let rows = s.query_map(duckdb::params![cutoff], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (name, count, recent) = row?;
            total += count;
            last24 += recent;
            by_type.push((name, count));
        }
        // Registered types with no rows yet still belong in the legend.
        for name in state.registry.names() {
            if !by_type.iter().any(|(t, _)| t == name) {
                by_type.push((name.to_string(), 0));
            }
        }

        let mut s = conn.prepare(&format!(
            "SELECT source_ip, count(*) FROM ({union_sql}) GROUP BY source_ip"
        ))?;
        let rows = s.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
        for row in rows {
            let (ip, c) = row?;
            *by_ip.entry(ip).or_insert(0) += c;
        }

        // Events by country (across all types) for the overview pie and map, plus
        // the set of distinct real country codes for the "Countries" KPI.
        let mut s = conn.prepare(&format!(
            "SELECT coalesce(nullif(country, ''), 'Unknown'), coalesce(country_code, ''), count(*) \
             FROM ({union_sql}) GROUP BY 1, 2"
        ))?;
        let rows = s.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (country, code, c) = row?;
            if !code.is_empty() {
                country_codes.insert(code.clone());
            }
            *by_country.entry((code, country)).or_insert(0) += c;
        }
    }

    // Map each source IP to its friendly name for the "by source" pie.
    let by_source: Vec<(String, i64)> = {
        let sources = state.sources.read().expect("sources lock poisoned");
        by_ip
            .into_iter()
            .map(|(ip, c)| (sources.get(&ip).map(|s| s.name.clone()).unwrap_or(ip), c))
            .collect()
    };
    // The overview map covers every log type at once. It's display-only: unlike
    // the dashboards, the home page has no filter for a country to drill into.
    let country_rows: Vec<geomap::CountryCount> = by_country
        .iter()
        .map(|((code, name), count)| geomap::CountryCount {
            code: code.clone(),
            name: name.clone(),
            count: *count,
        })
        .collect();
    let map = geomap::build(&country_rows, None);

    let (source_gradient, source_slices) = build_pie(by_source);
    let (type_gradient, type_slices) = build_pie(by_type);
    let (country_gradient, country_slices) =
        build_pie(by_country.into_iter().map(|((_, name), c)| (name, c)).collect());

    let mut ctx = tera::Context::new();
    ctx.insert("active", "home");
    ctx.insert("active_category", "");
    chrome(&mut ctx, &state);
    ctx.insert("source_count", &state.sources.read().expect("sources lock poisoned").len());
    ctx.insert("log_types", &state.registry.names());
    ctx.insert("total_logs", &total);
    ctx.insert("last24", &last24);
    ctx.insert("avg_per_min", &format!("{:.2}", last24 as f64 / 1440.0));
    ctx.insert("country_count", &country_codes.len());
    // Storage: what the database occupies on disk, and the retention window
    // that bounds it (DuckDB reuses freed space but never shrinks the file, so
    // this is a high-water mark between compactions).
    ctx.insert(
        "db_size",
        &apache::human_bytes(crate::retention::database_size_bytes(&state.config.db_path) as i64),
    );
    ctx.insert("retention_days", &state.config.retention_days);
    ctx.insert("source_gradient", &source_gradient);
    ctx.insert("source_slices", &source_slices);
    ctx.insert("type_gradient", &type_gradient);
    ctx.insert("type_slices", &type_slices);
    ctx.insert("country_gradient", &country_gradient);
    ctx.insert("country_slices", &country_slices);
    ctx.insert("map", &map);
    ctx.insert("has_data", &(total > 0));
    Ok(Html(state.tera.render("index.html", &ctx)?))
}

// ─────────────────────────────────────────────────────────────────────────────
// overview_union(registry)
// Every log type's rows as one relation: type name, sender, time and country.
// A type that stores no geolocation (general logs have no client address to
// resolve) contributes NULLs rather than being asked for columns its table does
// not have — which is what broke the overview when the first such type landed.
// ─────────────────────────────────────────────────────────────────────────────
fn overview_union(registry: &crate::logtype::Registry) -> String {
    registry
        .names()
        .iter()
        .map(|name| {
            let geo = match registry.get(name).map(|t| t.has_geo()) {
                Some(false) => "CAST(NULL AS VARCHAR), CAST(NULL AS VARCHAR)",
                _ => "country, country_code",
            };
            format!("SELECT '{name}' AS log_type, source_ip, ts, {geo} FROM {name}")
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ")
}

// One pie slice: label, count, percent (formatted), and colour.
#[derive(Serialize)]
struct Slice {
    label: String,
    count: i64,
    pct: String,
    color: String,
}

// Builds a CSS conic-gradient string + legend slices from "(label, count)" items.
// Caps at the top 7 by count, rolling the rest into an "Other" slice.
fn build_pie(mut items: Vec<(String, i64)>) -> (String, Vec<Slice>) {
    items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let palette = [
        "#4f9cf9", "#3fb950", "#d8a02a", "#a371f7", "#2dd4bf", "#f78166", "#e2555a", "#8b949e",
    ];
    let other: i64 = if items.len() > 8 {
        items.split_off(7).iter().map(|(_, c)| c).sum()
    } else {
        0
    };
    let total: i64 = items.iter().map(|(_, c)| c).sum::<i64>() + other;

    let mut slices = Vec::new();
    let mut parts = Vec::new();
    let mut cum = 0.0f64;
    for (i, (label, count)) in items.into_iter().enumerate() {
        let pct = if total > 0 { count as f64 * 100.0 / total as f64 } else { 0.0 };
        let color = palette[i % palette.len()].to_string();
        let end = cum + pct;
        parts.push(format!("{color} {cum:.3}% {end:.3}%"));
        cum = end;
        slices.push(Slice { label, count, pct: format!("{pct:.1}"), color });
    }
    if other > 0 {
        let pct = other as f64 * 100.0 / total as f64;
        parts.push(format!("#6e7681 {cum:.3}% 100%"));
        slices.push(Slice { label: "Other".into(), count: other, pct: format!("{pct:.1}"), color: "#6e7681".into() });
    }
    (parts.join(", "), slices)
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /sources
// Renders the source-management page: a table of configured sources plus the
// add form. Used directly and as the re-render target on validation errors.
// ─────────────────────────────────────────────────────────────────────────────
async fn sources_page(State(state): State<Arc<AppState>>) -> Result<Html<String>, AppError> {
    render_sources(&state, None)
}

// Form body for adding a source.
#[derive(Deserialize)]
struct AddForm {
    name: String,
    ip: String,
    log_type: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /sources
// Adds (or updates) a source. Validates the log type against the registry and
// the IP/name via sources::add. On success redirects back (PRG); on a bad input
// re-renders the page with an error banner.
// ─────────────────────────────────────────────────────────────────────────────
async fn add_source(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<AddForm>,
) -> Result<axum::response::Response, AppError> {
    if !state.registry.names().contains(&form.log_type.as_str()) {
        return Ok(render_sources(&state, Some(format!("unknown log type '{}'", form.log_type)))?
            .into_response());
    }

    let result = {
        let conn = state.db.lock().expect("db mutex poisoned");
        sources::add(&conn, &form.name, &form.ip, &form.log_type)
    };
    match result {
        Ok(()) => {
            state.reload_sources()?;
            audit::record(
                "source.add",
                &actor(addr),
                &format!("{} ({}) as {}", form.name, form.ip, form.log_type),
            );
            Ok(Redirect::to("/sources").into_response())
        }
        // Validation errors (bad IP, empty name) are shown to the user inline.
        Err(e) => Ok(render_sources(&state, Some(e.to_string()))?.into_response()),
    }
}

// Form body for removing a source.
#[derive(Deserialize)]
struct DeleteForm {
    ip: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /sources/delete
// Removes the source with the given IP, then redirects back.
// ─────────────────────────────────────────────────────────────────────────────
async fn delete_source(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<DeleteForm>,
) -> Result<Redirect, AppError> {
    {
        let conn = state.db.lock().expect("db mutex poisoned");
        sources::remove(&conn, &form.ip)?;
    }
    state.reload_sources()?;
    audit::record("source.remove", &actor(addr), &form.ip);
    Ok(Redirect::to("/sources"))
}

// Renders the sources page with the current source list and an optional error.
fn render_sources(state: &Arc<AppState>, error: Option<String>) -> Result<Html<String>, AppError> {
    let mut list: Vec<Source> = state
        .sources
        .read()
        .expect("sources lock poisoned")
        .values()
        .cloned()
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));

    let mut ctx = tera::Context::new();
    ctx.insert("active", "sources");
    ctx.insert("active_category", "");
    chrome(&mut ctx, state);
    ctx.insert("sources", &list);
    ctx.insert("log_types", &state.registry.names());
    if let Some(e) = error {
        ctx.insert("error", &e);
    }
    Ok(Html(state.tera.render("sources.html", &ctx)?))
}

// One row of the temporary /apache/recent inspection feed.
#[derive(Serialize)]
struct RecentRow {
    source_ip: String,
    remote_host: String,
    auth_user: String,
    ts: Option<String>,
    method: String,
    path: String,
    protocol: String,
    status: Option<i32>,
    bytes: Option<i64>,
    user_agent: String,
    received_at: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /apache/recent
// Returns the 50 most recently received Apache rows as JSON. Temporary endpoint
// for verifying ingestion; superseded by the dashboard later.
// ─────────────────────────────────────────────────────────────────────────────
async fn apache_recent(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<RecentRow>>, AppError> {
    blocking(move || recent_rows(&state)).await
}

// The rows for apache_recent, on a blocking thread.
fn recent_rows(state: &AppState) -> Result<Json<Vec<RecentRow>>, AppError> {
    let conn = state.reader.get();
    let mut stmt = conn.prepare(
        r#"SELECT source_ip, remote_host, auth_user, CAST(ts AS VARCHAR),
                  method, path, protocol, status, bytes, user_agent,
                  CAST(received_at AS VARCHAR)
           FROM apache
           ORDER BY received_at DESC
           LIMIT 50"#,
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(RecentRow {
                source_ip: row.get(0)?,
                remote_host: row.get(1)?,
                auth_user: row.get(2)?,
                ts: row.get(3)?,
                method: row.get(4)?,
                path: row.get(5)?,
                protocol: row.get(6)?,
                status: row.get(7)?,
                bytes: row.get(8)?,
                user_agent: row.get(9)?,
                received_at: row.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(rows))
}

// Error wrapper that turns any internal error into a logged 500 response.
struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        tracing::error!("request failed: {:#}", self.0);
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logtype::Registry;

    // The session cookie is Secure only when the browser is on HTTPS: forced by
    // config, or reported by a reverse proxy. On plain HTTP it must stay off or
    // the browser would never send it back and sign-in would loop.
    #[test]
    fn marks_the_session_cookie_secure_only_over_https() {
        let proxied = |proto: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-proto", proto.parse().unwrap());
            h
        };
        assert!(!is_https(false, &HeaderMap::new()));
        assert!(is_https(true, &HeaderMap::new()));
        assert!(is_https(false, &proxied("https")));
        assert!(is_https(false, &proxied("HTTPS")));
        assert!(is_https(false, &proxied("https, http")));
        assert!(!is_https(false, &proxied("http")));
        assert!(!is_https(false, &proxied("http, https")));

        let cookie = session_cookie("token".into(), true);
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(session_cookie("token".into(), false).secure(), Some(false));
        assert_eq!(cookie.name(), COOKIE);
        assert_eq!(cookie.max_age(), Some(time::Duration::hours(auth::SESSION_HOURS)));
    }

    // The overview reads every registered table through one union, so a type
    // whose table lacks a column the union selects takes the whole home page
    // down with a binder error. Running it against the real schemas catches
    // that the moment a type is added.
    #[test]
    fn the_overview_union_runs_against_every_registered_type() {
        let registry = Registry::with_defaults();
        let conn = duckdb::Connection::open_in_memory().unwrap();
        registry.init_all(&conn).unwrap();

        let sql = overview_union(&registry);
        for query in [
            format!("SELECT log_type, count(*) FROM ({sql}) GROUP BY log_type"),
            format!("SELECT source_ip, count(*) FROM ({sql}) GROUP BY source_ip"),
            format!(
                "SELECT coalesce(nullif(country, ''), 'Unknown'), coalesce(country_code, ''), \
                 count(*) FROM ({sql}) GROUP BY 1, 2"
            ),
        ] {
            conn.prepare(&query)
                .unwrap_or_else(|e| panic!("overview query failed: {e}\n{query}"))
                .query_map([], |_| Ok(()))
                .unwrap()
                .for_each(drop);
        }
    }

    // Clicking a bar must pin exactly the period the bar stood for: the window a
    // bar links to has to line up with the next bar's start, or a click would
    // silently drop (or double-count) events at the seam.
    #[test]
    fn bar_windows_tile_the_range_without_gaps() {
        for range in ["1h", "24h", "7d", "30d", "1y"] {
            let series = timeline_series(range);
            for pair in series.windows(2) {
                assert_eq!(
                    bucket_end(range, pair[0].0),
                    pair[1].0,
                    "{range}: bucket at {} does not end where the next begins",
                    pair[0].0
                );
            }
        }
    }

    // Inside a pinned window the timeline zooms in, and the zoomed buckets must
    // stay within the window and on the grid DuckDB groups by.
    #[test]
    fn a_pinned_window_buckets_inside_itself() {
        // 02:00–03:00 UTC on 2026-09-01, the hour a "2am" click pins.
        let from = 1_788_228_000;
        let to = from + 3600;
        let (series, sql, gran) = timeline_window(from, to);
        assert_eq!(sql, "time_bucket(INTERVAL '5 minutes', ts)");
        assert_eq!(gran, "time");
        assert_eq!(series.len(), 12);
        assert_eq!(series[0].0, from);
        assert!(series.iter().all(|(at, _)| *at >= from && *at < to));
        assert!(series.windows(2).all(|w| w[1].0 - w[0].0 == 300));

        // A one-minute window is the floor: it still yields a bar, so clicking
        // it again is a no-op rather than an empty chart.
        let (series, _, _) = timeline_window(from, from + 60);
        assert_eq!(series.len(), 1);
    }

    // The window bounds are half-open, so neighbouring bars never share an event.
    #[test]
    fn window_sql_binds_half_open_bounds() {
        let (cond, bounds) = window_sql(1_788_228_000, 1_788_231_600);
        assert!(cond.contains(">= CAST(? AS TIMESTAMP)") && cond.contains("< CAST(? AS TIMESTAMP)"));
        assert_eq!(bounds, vec!["2026-09-01 02:00:00", "2026-09-01 03:00:00"]);
        assert_eq!(window_label(1_788_228_000, 1_788_231_600), "2026-09-01 02:00–03:00");
        let (_, wild) = window_sql(-5, i64::MAX);
        assert_eq!(wild, vec!["1970-01-01 00:00:00", "9999-12-31 23:59:59"]);
    }
}

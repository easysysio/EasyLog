// =============================================================================
// web/users.rs — the Users page (admins) and My account (everyone)
//
// GET  /users                 every account, and a form to add one
// POST /users/add             username, role, password, confirm
// POST /users/role            username, role
// POST /users/password        username, password, confirm  (an admin's reset)
// POST /users/disable|enable  username
// POST /users/delete          username
// GET  /account               who you are, and a form to change your password
// POST /account/password      current, password, confirm
//
// The /users routes are admin-only (require_admin); every POST carries the
// CSRF token (require_auth). The rules — usernames, the last admin, not
// demoting yourself — live in crate::users; this file adds what a change
// means for sessions: a disabled or deleted account, or one whose password an
// admin reset, is signed out everywhere, and a changed role applies to the
// account's open sessions at once. Passwords are hashed with the database lock
// released. Each change goes to the audit log, and the page says what was done.
// =============================================================================

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Form,
    extract::{ConnectInfo, Query, State},
    http::HeaderMap,
    response::{Html, IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use super::{AppError, CURRENT, actor, capitalized, chrome, is_https, session_cookie};
use crate::auth::{self, Role};
use crate::logging::audit;
use crate::state::AppState;
use crate::users;

/// What a finished change says when the page reloads, by its `done` key. Only
/// these fixed messages can be shown, so the URL can't put words on the page.
const DONE: [(&str, &str); 7] = [
    ("added", "Account added."),
    ("role", "Role changed. It applies at once, even to open sessions."),
    ("password", "Password reset. The account was signed out everywhere."),
    ("disabled", "Account disabled and signed out everywhere."),
    ("enabled", "Account enabled."),
    ("deleted", "Account deleted and signed out everywhere."),
    ("own_password", "Your password was changed. Your other sessions were signed out."),
];

#[derive(Deserialize, Default)]
pub(super) struct Done {
    done: Option<String>,
}

// The message for a `done` key, if it is one.
fn done_message(done: &Done) -> Option<&'static str> {
    let key = done.done.as_deref()?;
    DONE.iter().find(|(k, _)| *k == key).map(|(_, msg)| *msg)
}

// An error from crate::users or auth as a sentence for the page.
fn sentence(e: &anyhow::Error) -> String {
    format!("{}.", capitalized(&e.to_string()))
}

// The signed-in user's name (require_auth has set it for every page here).
fn me() -> String {
    CURRENT.try_with(|s| s.username.clone()).unwrap_or_default()
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /users
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn page(State(state): State<Arc<AppState>>, Query(done): Query<Done>) -> Result<Response, AppError> {
    render_users(&state, None, done_message(&done))
}

// Renders the Users page with an optional error or confirmation.
fn render_users(state: &AppState, error: Option<String>, notice: Option<&str>) -> Result<Response, AppError> {
    let list = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::list(&conn)?
    };
    let mut ctx = tera::Context::new();
    ctx.insert("active", "users");
    ctx.insert("active_category", "");
    chrome(&mut ctx, state);
    ctx.insert("users", &list);
    ctx.insert("me", &me());
    ctx.insert("min_password", &auth::MIN_PASSWORD);
    if let Some(e) = error {
        ctx.insert("error", &e);
    }
    if let Some(n) = notice {
        ctx.insert("notice", n);
    }
    Ok(Html(state.tera.render("users.html", &ctx)?).into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// new_hash(password, confirm)
// Checks a new password and its confirmation, then hashes it off the async
// runtime. Err carries the sentence to show.
// ─────────────────────────────────────────────────────────────────────────────
async fn new_hash(password: String, confirm: &str) -> Result<Result<String, String>, AppError> {
    if password != confirm {
        return Ok(Err("The passwords don't match.".to_string()));
    }
    if let Err(e) = auth::check_new_password(&password) {
        return Ok(Err(sentence(&e)));
    }
    Ok(Ok(tokio::task::spawn_blocking(move || auth::hash_password(&password)).await??))
}

#[derive(Deserialize)]
pub(super) struct AddForm {
    username: String,
    role: String,
    password: String,
    confirm: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /users/add
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn add(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<AddForm>,
) -> Result<Response, AppError> {
    let Some(role) = Role::parse(&form.role) else {
        return render_users(&state, Some("Choose a role.".into()), None);
    };
    // Checked before hashing, so a bad name doesn't cost a second of bcrypt.
    if let Err(e) = users::check_username(&form.username) {
        return render_users(&state, Some(sentence(&e)), None);
    }
    let hash = match new_hash(form.password, &form.confirm).await? {
        Ok(hash) => hash,
        Err(msg) => return render_users(&state, Some(msg), None),
    };
    let added = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::add(&conn, &form.username, role, &hash)
    };
    match added {
        Ok(name) => {
            audit::record("user.add", &actor(addr), &format!("{name} as {}", role.as_str()));
            Ok(Redirect::to("/users?done=added").into_response())
        }
        Err(e) => render_users(&state, Some(sentence(&e)), None),
    }
}

#[derive(Deserialize)]
pub(super) struct RoleForm {
    username: String,
    role: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /users/role
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn set_role(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<RoleForm>,
) -> Result<Response, AppError> {
    let Some(role) = Role::parse(&form.role) else {
        return render_users(&state, Some("Choose a role.".into()), None);
    };
    let changed = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::set_role(&conn, &form.username, role, &me())
    };
    match changed {
        Ok(()) => {
            state.sessions.set_role(&form.username, role);
            audit::record("user.role", &actor(addr), &format!("{} is now {}", form.username, role.as_str()));
            Ok(Redirect::to("/users?done=role").into_response())
        }
        Err(e) => render_users(&state, Some(sentence(&e)), None),
    }
}

#[derive(Deserialize)]
pub(super) struct ResetForm {
    username: String,
    password: String,
    confirm: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /users/password — an admin sets another account's password. Your own
// is changed under My account, which asks for the current one.
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn reset_password(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<ResetForm>,
) -> Result<Response, AppError> {
    if form.username == me() {
        return render_users(&state, Some("Change your own password under My account.".into()), None);
    }
    let hash = match new_hash(form.password, &form.confirm).await? {
        Ok(hash) => hash,
        Err(msg) => return render_users(&state, Some(msg), None),
    };
    let reset = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::set_password_hash(&conn, &form.username, &hash)
            .and_then(|()| state.sessions.end_all_for(&conn, &form.username))
    };
    match reset {
        Ok(_) => {
            audit::record("user.password_reset", &actor(addr), &form.username);
            Ok(Redirect::to("/users?done=password").into_response())
        }
        Err(e) => render_users(&state, Some(sentence(&e)), None),
    }
}

#[derive(Deserialize)]
pub(super) struct NameForm {
    username: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /users/disable · /users/enable · /users/delete
// Disabling or deleting signs the account out everywhere.
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn disable(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<NameForm>,
) -> Result<Response, AppError> {
    let done = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::set_disabled(&conn, &form.username, true, &me())
            .and_then(|()| state.sessions.end_all_for(&conn, &form.username))
    };
    match done {
        Ok(_) => {
            audit::record("user.disable", &actor(addr), &form.username);
            Ok(Redirect::to("/users?done=disabled").into_response())
        }
        Err(e) => render_users(&state, Some(sentence(&e)), None),
    }
}

pub(super) async fn enable(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<NameForm>,
) -> Result<Response, AppError> {
    let done = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::set_disabled(&conn, &form.username, false, &me())
    };
    match done {
        Ok(()) => {
            audit::record("user.enable", &actor(addr), &form.username);
            Ok(Redirect::to("/users?done=enabled").into_response())
        }
        Err(e) => render_users(&state, Some(sentence(&e)), None),
    }
}

pub(super) async fn delete(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<NameForm>,
) -> Result<Response, AppError> {
    let done = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::delete(&conn, &form.username, &me())
            .and_then(|()| state.sessions.end_all_for(&conn, &form.username))
    };
    match done {
        Ok(_) => {
            audit::record("user.delete", &actor(addr), &form.username);
            Ok(Redirect::to("/users?done=deleted").into_response())
        }
        Err(e) => render_users(&state, Some(sentence(&e)), None),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /account
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn account_page(
    State(state): State<Arc<AppState>>,
    Query(done): Query<Done>,
) -> Result<Response, AppError> {
    render_account(&state, None, done_message(&done))
}

// Renders My account with an optional error or confirmation.
fn render_account(state: &AppState, error: Option<String>, notice: Option<&str>) -> Result<Response, AppError> {
    let mut ctx = tera::Context::new();
    ctx.insert("active", "account");
    ctx.insert("active_category", "");
    chrome(&mut ctx, state);
    let role = CURRENT.try_with(|s| s.role).unwrap_or(Role::Viewer);
    ctx.insert("role_label", role.label());
    ctx.insert("min_password", &auth::MIN_PASSWORD);
    if let Some(e) = error {
        ctx.insert("error", &e);
    }
    if let Some(n) = notice {
        ctx.insert("notice", n);
    }
    Ok(Html(state.tera.render("account.html", &ctx)?).into_response())
}

#[derive(Deserialize)]
pub(super) struct OwnPasswordForm {
    current: String,
    password: String,
    confirm: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /account/password
// Changes your own password, given the current one. Every other session of
// the account ends; this browser gets a fresh session, so it stays signed in.
// A wrong current password counts as a failed sign-in for throttling.
// ─────────────────────────────────────────────────────────────────────────────
pub(super) async fn change_own_password(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<OwnPasswordForm>,
) -> Result<Response, AppError> {
    let username = me();
    let ip = addr.ip().to_string();
    if state.throttle.blocked_for(&ip, &username).is_some() {
        return render_account(&state, Some("Too many wrong passwords. Try again later.".into()), None);
    }
    let account = {
        let conn = state.db.lock().expect("db mutex poisoned");
        auth::account(&conn, &username)?
    };
    let Some(account) = account else {
        return render_account(&state, Some("This account no longer exists.".into()), None);
    };
    let current = form.current;
    let stored = account.password_hash.clone();
    let ok = tokio::task::spawn_blocking(move || auth::check_password(Some(&stored), &current)).await?;
    if !ok {
        state.throttle.failed(&ip, &username);
        audit::record("account.password", &actor(addr), "refused: wrong current password");
        return render_account(&state, Some("Your current password is wrong.".into()), None);
    }
    let hash = match new_hash(form.password, &form.confirm).await? {
        Ok(hash) => hash,
        Err(msg) => return render_account(&state, Some(msg), None),
    };
    let token = {
        let conn = state.db.lock().expect("db mutex poisoned");
        users::set_password_hash(&conn, &username, &hash)?;
        state.sessions.end_all_for(&conn, &username)?;
        state.sessions.create(&conn, &username, account.role)?.0
    };
    audit::record("account.password", &actor(addr), "changed own password");
    let secure = is_https(state.config.secure_cookies, &headers);
    Ok((jar.add(session_cookie(token, secure)), Redirect::to("/account?done=own_password")).into_response())
}

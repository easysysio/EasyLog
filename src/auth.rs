// =============================================================================
// auth.rs — accounts, passwords, sessions and sign-in throttling
//
// The web UI is behind sign-in; the syslog listeners are not affected.
//
//   * Accounts live in `users`, passwords as bcrypt hashes, each with a role
//     (Admin or Viewer, see Role) and a disabled flag. The first account is
//     created on first run (GUI setup); the rest are managed in users.rs. bcrypt is slow on purpose, so a hash
//     is computed or checked with the database lock released (see
//     web/mod.rs): a sign-in must not pause log ingestion.
//   * A session is a random token in an HttpOnly cookie. The database keeps
//     only the token's SHA-256, so a copy of the database can't be used to sign
//     in, and each session ends after SESSION_HOURS. Sessions are also held in
//     memory, so checking one on every page never waits for the database lock.
//     Each session has its own CSRF token, which every form must send back.
//   * A sign-in for an unknown username is checked against a dummy hash, so
//     how long the reply takes doesn't say which usernames exist.
//   * Repeated failed sign-ins are throttled per address and per address and
//     username (see Throttle).
// =============================================================================

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Result, bail};
use chrono::{Duration, NaiveDateTime, SubsecRound, Utc};
use duckdb::{Connection, params};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

/// How long a session lasts from sign-in.
pub const SESSION_HOURS: i64 = 12;
/// What an account may do. Admins manage sources and users; viewers see every
/// dashboard and log line but change nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    // ─────────────────────────────────────────────────────────────────────────
    // Role::as_str() / Role::parse(s)
    // The role as stored and sent by forms ("admin", "viewer"), and back.
    // Anything else is not a role.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s.trim() {
            "admin" => Some(Role::Admin),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }

    // The role's name for people.
    pub fn label(self) -> &'static str {
        match self {
            Role::Admin => "Admin",
            Role::Viewer => "Viewer",
        }
    }
}

/// The shortest password a new or changed password may be.
pub const MIN_PASSWORD: usize = 8;
/// bcrypt only reads a password's first 72 bytes, so a longer one would be a
/// promise it can't keep.
pub const MAX_PASSWORD_BYTES: usize = 72;

// ─────────────────────────────────────────────────────────────────────────────
// init_schema(conn)
// Creates the `users`, `sessions` and `app_meta` tables if absent, and brings
// a `users` table from before 1.0 up to date (see add_role_columns).
// ─────────────────────────────────────────────────────────────────────────────
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            username      VARCHAR PRIMARY KEY,
            password_hash VARCHAR NOT NULL,
            created_at    TIMESTAMP DEFAULT now(),
            role          VARCHAR DEFAULT 'admin',
            disabled      BOOLEAN DEFAULT false
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash VARCHAR NOT NULL,
            username   VARCHAR NOT NULL,
            csrf       VARCHAR NOT NULL,
            created_at TIMESTAMP NOT NULL,
            expires_at TIMESTAMP NOT NULL
        );
        CREATE TABLE IF NOT EXISTS app_meta (
            name  VARCHAR PRIMARY KEY,
            value VARCHAR NOT NULL
        );
        "#,
    )?;
    add_role_columns(conn)?;
    // Sessions used to be a signed cookie, verified with a key kept here; that
    // key now has no use.
    conn.execute("DELETE FROM app_meta WHERE name = 'cookie_key'", [])?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// add_role_columns(conn)
// Adds `role` and `disabled` to a `users` table from before 1.0, once. There
// was one account then and no roles, so it becomes an admin.
//
// The CHECKPOINT matters: DuckDB can't replay an ADD COLUMN on a table that has
// a `DEFAULT now()` column from its write-ahead log ("no default database
// set"), so if the server stopped before its next checkpoint, the database
// would no longer open. Checkpointing at once leaves nothing to replay.
// ─────────────────────────────────────────────────────────────────────────────
fn add_role_columns(conn: &Connection) -> Result<()> {
    let have: i64 = conn.query_row(
        "SELECT count(*) FROM information_schema.columns \
         WHERE table_name = 'users' AND column_name IN ('role', 'disabled')",
        [],
        |r| r.get(0),
    )?;
    if have == 2 {
        return Ok(());
    }
    conn.execute_batch(
        r#"
        ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR DEFAULT 'admin';
        ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled BOOLEAN DEFAULT false;
        CHECKPOINT;
        "#,
    )?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// admin_exists(conn)
// Whether any user has been created yet (drives the first-run setup flow).
// ─────────────────────────────────────────────────────────────────────────────
pub fn admin_exists(conn: &Connection) -> Result<bool> {
    let mut stmt = conn.prepare("SELECT count(*) FROM users")?;
    let mut rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
    Ok(rows.next().transpose()?.unwrap_or(0) > 0)
}

// ─────────────────────────────────────────────────────────────────────────────
// check_new_password(password)
// The rules for a password being set: at least MIN_PASSWORD characters and at
// most MAX_PASSWORD_BYTES bytes. Existing passwords are not re-checked.
// ─────────────────────────────────────────────────────────────────────────────
pub fn check_new_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD {
        bail!("password must be at least {MIN_PASSWORD} characters");
    }
    if password.len() > MAX_PASSWORD_BYTES {
        bail!("password must be at most {MAX_PASSWORD_BYTES} bytes");
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// hash_password(password)
// bcrypt hash of a password. Slow by design: call it without the DB lock held.
// ─────────────────────────────────────────────────────────────────────────────
pub fn hash_password(password: &str) -> Result<String> {
    Ok(bcrypt::hash(password, bcrypt::DEFAULT_COST)?)
}

// ─────────────────────────────────────────────────────────────────────────────
// create_first_admin(conn, username, hash)
// Stores the first account, from a hash computed beforehand. Refuses when an
// account already exists — checked here, under the lock, so two setup forms
// submitted together can't both create one.
// ─────────────────────────────────────────────────────────────────────────────
pub fn create_first_admin(conn: &Connection, username: &str, hash: &str) -> Result<()> {
    let username = crate::users::check_username(username)?;
    if admin_exists(conn)? {
        bail!("an admin account already exists");
    }
    conn.execute(
        "INSERT INTO users (username, password_hash, role, disabled) VALUES (?, ?, 'admin', false)",
        params![username, hash],
    )?;
    Ok(())
}

/// What signing in needs to know about an account.
#[derive(Debug, Clone, PartialEq)]
pub struct Account {
    pub password_hash: String,
    pub role: Role,
    pub disabled: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// account(conn, username)
// The account's hash, role and state, or None if there is no such account.
// Cheap: the slow comparison is check_password's, done after the lock is
// released. A role that isn't one (an edited database) reads as Viewer, the
// one that can change nothing.
// ─────────────────────────────────────────────────────────────────────────────
pub fn account(conn: &Connection, username: &str) -> Result<Option<Account>> {
    let mut stmt = conn.prepare(
        "SELECT password_hash, coalesce(role, 'admin'), coalesce(disabled, false) FROM users WHERE username = ?",
    )?;
    let mut rows = stmt.query_map(params![username.trim()], |r| {
        Ok(Account {
            password_hash: r.get(0)?,
            role: Role::parse(&r.get::<_, String>(1)?).unwrap_or(Role::Viewer),
            disabled: r.get(2)?,
        })
    })?;
    Ok(rows.next().transpose()?)
}

// ─────────────────────────────────────────────────────────────────────────────
// check_password(hash, password)
// Whether the password matches. With no account (None) it is checked against a
// dummy hash and fails, taking as long as a real check would.
// ─────────────────────────────────────────────────────────────────────────────
pub fn check_password(hash: Option<&str>, password: &str) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    match hash {
        Some(h) => bcrypt::verify(password, h).unwrap_or(false),
        None => {
            let dummy = DUMMY.get_or_init(|| {
                bcrypt::hash("no such account", bcrypt::DEFAULT_COST).unwrap_or_default()
            });
            let _ = bcrypt::verify(password, dummy);
            false
        }
    }
}

/// A signed-in session, as the web layer sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub username: String,
    pub role: Role,
    /// Sent back by every form; checked on every POST.
    pub csrf: String,
    pub expires_at: NaiveDateTime,
}

/// Every live session, by the SHA-256 of its token. The database holds the
/// same rows so sessions survive a restart; reads never touch it.
#[derive(Default)]
pub struct SessionStore {
    live: RwLock<HashMap<String, Session>>,
}

impl SessionStore {
    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::load(conn)
    // Drops expired sessions, and sessions of accounts that are gone or
    // disabled, from the database, and loads the rest with each account's
    // current role.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn load(conn: &Connection) -> Result<SessionStore> {
        let now = Utc::now().naive_utc();
        conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ? \
             OR username NOT IN (SELECT username FROM users WHERE NOT coalesce(disabled, false))",
            params![now],
        )?;
        let mut stmt = conn.prepare(
            "SELECT s.token_hash, s.username, coalesce(u.role, 'admin'), s.csrf, s.expires_at \
             FROM sessions s JOIN users u ON u.username = s.username",
        )?;
        let live = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    Session {
                        username: r.get(1)?,
                        role: Role::parse(&r.get::<_, String>(2)?).unwrap_or(Role::Viewer),
                        csrf: r.get(3)?,
                        expires_at: r.get(4)?,
                    },
                ))
            })?
            .collect::<Result<HashMap<_, _>, _>>()?;
        Ok(SessionStore { live: RwLock::new(live) })
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::create(conn, username)
    // Starts a session: returns the token for the cookie (never stored) and the
    // session. Expired rows are swept from the database on the way.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn create(&self, conn: &Connection, username: &str, role: Role) -> Result<(String, Session)> {
        self.create_at(conn, username, role, Utc::now().naive_utc())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::create_at(conn, username, role, now)
    // create() at a given time, so tests can use a clock with nanoseconds as
    // Linux's has. The time is cut to whole microseconds, which is what the
    // database keeps, so a session read back after a restart is the same.
    // ─────────────────────────────────────────────────────────────────────────
    fn create_at(&self, conn: &Connection, username: &str, role: Role, now: NaiveDateTime) -> Result<(String, Session)> {
        let now = now.trunc_subsecs(6);
        let token = random_hex(32);
        let session = Session {
            username: username.to_string(),
            role,
            csrf: random_hex(32),
            expires_at: now + Duration::hours(SESSION_HOURS),
        };
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", params![now])?;
        conn.execute(
            "INSERT INTO sessions (token_hash, username, csrf, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            params![token_hash(&token), session.username, session.csrf, now, session.expires_at],
        )?;
        let mut live = self.live.write().expect("sessions lock poisoned");
        live.retain(|_, s| s.expires_at > now);
        live.insert(token_hash(&token), session.clone());
        Ok((token, session))
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::get(token)
    // The live session for a cookie's token, or None if there is none or it
    // has expired. Memory only.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn get(&self, token: &str) -> Option<Session> {
        let live = self.live.read().expect("sessions lock poisoned");
        live.get(&token_hash(token))
            .filter(|s| s.expires_at > Utc::now().naive_utc())
            .cloned()
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::end(conn, token)
    // Ends one session (sign-out).
    // ─────────────────────────────────────────────────────────────────────────
    pub fn end(&self, conn: &Connection, token: &str) -> Result<()> {
        let hash = token_hash(token);
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", params![hash])?;
        self.live.write().expect("sessions lock poisoned").remove(&hash);
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::end_all_for(conn, username)
    // Ends every session of one account — for a deleted or disabled account or
    // a changed password. Returns how many were ended.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn end_all_for(&self, conn: &Connection, username: &str) -> Result<usize> {
        conn.execute("DELETE FROM sessions WHERE username = ?", params![username])?;
        let mut live = self.live.write().expect("sessions lock poisoned");
        let before = live.len();
        live.retain(|_, s| s.username != username);
        Ok(before - live.len())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionStore::set_role(username, role)
    // Applies a changed role to the account's open sessions at once, without
    // signing it out. The database copy reads the role from `users` on load.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn set_role(&self, username: &str, role: Role) {
        let mut live = self.live.write().expect("sessions lock poisoned");
        for s in live.values_mut().filter(|s| s.username == username) {
            s.role = role;
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// token_hash(token)
// What the database keeps of a session token: its SHA-256, in hex.
// ─────────────────────────────────────────────────────────────────────────────
fn token_hash(token: &str) -> String {
    to_hex(&Sha256::digest(token.as_bytes()))
}

/// How many password hashes may be computed at once. Each takes a CPU core for
/// a fraction of a second on purpose, so a flood of sign-ins must queue rather
/// than take every core.
static PASSWORD_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

// ─────────────────────────────────────────────────────────────────────────────
// verify(hash, password) / hash_new(password)
// check_password and hash_password for async code: on a blocking thread, and
// at most PASSWORD_WORK at a time.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn verify(hash: Option<String>, password: String) -> Result<bool> {
    let _turn = PASSWORD_WORK.acquire().await?;
    Ok(tokio::task::spawn_blocking(move || check_password(hash.as_deref(), &password)).await?)
}

pub async fn hash_new(password: String) -> Result<String> {
    let _turn = PASSWORD_WORK.acquire().await?;
    tokio::task::spawn_blocking(move || hash_password(&password)).await?
}

// ─────────────────────────────────────────────────────────────────────────────
// random_password()
// A 16-character password from letters and digits that can't be mistaken for
// one another (no 0/O, 1/l/I), for the recovery command to print.
// ─────────────────────────────────────────────────────────────────────────────
pub fn random_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    // 256 isn't a multiple of 56, so a byte is redrawn when it falls in the
    // uneven tail, keeping every character equally likely.
    let limit = 256 - 256 % ALPHABET.len();
    buf.iter()
        .map(|&b| {
            let mut b = b as usize;
            while b >= limit {
                let mut one = [0u8; 1];
                OsRng.fill_bytes(&mut one);
                b = one[0] as usize;
            }
            ALPHABET[b % ALPHABET.len()] as char
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// random_hex(bytes)
// `bytes` bytes from the operating system's secure random source, as hex.
// ─────────────────────────────────────────────────────────────────────────────
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    to_hex(&buf)
}

// Hex-encode bytes.
fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ─────────────────────────────────────────────────────────────────────────────
// same_secret(a, b)
// Compares two secrets in time that doesn't depend on where they first differ.
// ─────────────────────────────────────────────────────────────────────────────
pub fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Sign-in attempts remembered per key, to slow guessing down. Every attempt
/// counts as a failure until its password proves right (see attempt). Two keys are
/// counted for each failure: the address alone and the address with the
/// username. Five failures for one account from one address, or twenty for
/// any accounts from one address, within FAILURE_WINDOW block that key until
/// the oldest ages out. Behind a reverse proxy every browser shares the proxy's
/// address, so the per-account limit is what usually applies there.
#[derive(Default)]
pub struct Throttle {
    failures: Mutex<HashMap<String, VecDeque<Instant>>>,
}

/// How long a failed sign-in counts.
pub const FAILURE_WINDOW: StdDuration = StdDuration::from_secs(15 * 60);
const MAX_PER_ACCOUNT: usize = 5;
const MAX_PER_ADDRESS: usize = 20;

impl Throttle {
    // ─────────────────────────────────────────────────────────────────────────
    // Throttle::attempt(ip, username)
    // Called before a password is checked. If the address or the account is
    // blocked, returns how long until it may try again. Otherwise counts the
    // attempt as a failure straight away — checking and counting in one step,
    // so simultaneous guesses can't all pass before any of them is counted —
    // and returns None. A right password takes the count back (succeeded).
    // Keys with nothing recent are dropped, so the map stays as small as the
    // recent failures.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn attempt(&self, ip: &str, username: &str) -> Option<StdDuration> {
        let mut failures = self.failures.lock().expect("throttle lock poisoned");
        let now = Instant::now();
        failures.retain(|_, times| {
            while times.front().is_some_and(|t| now.duration_since(*t) >= FAILURE_WINDOW) {
                times.pop_front();
            }
            !times.is_empty()
        });
        let keys = [(account_key(ip, username), MAX_PER_ACCOUNT), (ip.to_string(), MAX_PER_ADDRESS)];
        let mut wait: Option<StdDuration> = None;
        for (key, max) in &keys {
            if let Some(times) = failures.get(key).filter(|t| t.len() >= *max) {
                let oldest = times[times.len() - max];
                let left = FAILURE_WINDOW.saturating_sub(now.duration_since(oldest));
                wait = Some(wait.map_or(left, |w| w.max(left)));
            }
        }
        if wait.is_none() {
            for (key, _) in keys {
                failures.entry(key).or_default().push_back(now);
            }
        }
        wait
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Throttle::succeeded(ip, username)
    // The password was right: clears that account's failures from that
    // address, and takes back the address's count for this attempt.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn succeeded(&self, ip: &str, username: &str) {
        let mut failures = self.failures.lock().expect("throttle lock poisoned");
        failures.remove(&account_key(ip, username));
        if let Some(times) = failures.get_mut(ip) {
            times.pop_back();
        }
    }
}

// The per-account throttle key. Usernames are compared case-insensitively here
// so "Admin" and "admin" share a count.
fn account_key(ip: &str, username: &str) -> String {
    format!("{ip}\n{}", username.trim().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn a_session_is_found_by_its_token_and_stored_only_as_a_hash() {
        let conn = conn();
        let store = SessionStore::default();
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('alice', 'x')", []).unwrap();
        let (token, session) = store.create(&conn, "alice", Role::Admin).unwrap();
        assert_eq!(store.get(&token), Some(session.clone()));
        assert_eq!(store.get("not-a-token"), None);
        // The token itself is nowhere in the database.
        let stored: String = conn.query_row("SELECT token_hash FROM sessions", [], |r| r.get(0)).unwrap();
        assert_ne!(stored, token);
        assert_eq!(stored, token_hash(&token));
        // A restart finds it again.
        assert_eq!(SessionStore::load(&conn).unwrap().get(&token), Some(session));
    }

    #[test]
    fn a_session_survives_a_restart_unchanged_with_a_nanosecond_clock() {
        // Linux's clock has nanoseconds; the database keeps microseconds.
        let conn = conn();
        let store = SessionStore::default();
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('alice', 'x')", []).unwrap();
        let now = Utc::now().naive_utc().with_nanosecond(123_456_789).unwrap();
        let (token, session) = store.create_at(&conn, "alice", Role::Admin, now).unwrap();
        assert_eq!(SessionStore::load(&conn).unwrap().get(&token), Some(session));
    }

    #[test]
    fn sessions_end_by_sign_out_by_account_and_by_expiry() {
        let conn = conn();
        let store = SessionStore::default();
        for u in ["alice", "bob"] {
            conn.execute("INSERT INTO users (username, password_hash) VALUES (?, 'x')", [u]).unwrap();
        }
        let (a1, _) = store.create(&conn, "alice", Role::Admin).unwrap();
        let (a2, _) = store.create(&conn, "alice", Role::Admin).unwrap();
        let (b, _) = store.create(&conn, "bob", Role::Viewer).unwrap();
        store.end(&conn, &a1).unwrap();
        assert!(store.get(&a1).is_none() && store.get(&a2).is_some());
        assert_eq!(store.end_all_for(&conn, "alice").unwrap(), 1);
        assert!(store.get(&a2).is_none() && store.get(&b).is_some());
        // Expired rows are neither served nor reloaded.
        let past = Utc::now().naive_utc() - Duration::minutes(1);
        conn.execute("UPDATE sessions SET expires_at = ?", params![past]).unwrap();
        assert!(SessionStore::load(&conn).unwrap().get(&b).is_none());
        let left: i64 = conn.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn passwords_are_checked_and_unknown_accounts_fail() {
        let hash = hash_password("correct horse").unwrap();
        assert!(check_password(Some(&hash), "correct horse"));
        assert!(!check_password(Some(&hash), "wrong horse"));
        assert!(!check_password(None, "correct horse"));
        assert!(check_new_password("short").is_err());
        assert!(check_new_password("seven77").is_err());
        assert!(check_new_password("eight888").is_ok());
        assert!(check_new_password(&"x".repeat(73)).is_err());
        assert!(check_new_password("long enough").is_ok());
    }

    #[test]
    fn only_one_first_admin_can_be_created() {
        let conn = conn();
        let hash = hash_password("long enough").unwrap();
        create_first_admin(&conn, "admin", &hash).unwrap();
        assert!(create_first_admin(&conn, "other", &hash).is_err());
        let admin = account(&conn, " admin ").unwrap().unwrap();
        assert_eq!((admin.password_hash, admin.role, admin.disabled), (hash, Role::Admin, false));
        assert_eq!(account(&conn, "nobody").unwrap(), None);
    }

    // An account from before roles existed is an admin; a restart keeps each
    // session's current role and drops those of disabled or deleted accounts.
    #[test]
    fn upgrading_keeps_the_admin_and_sessions_follow_their_account() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE users (username VARCHAR PRIMARY KEY, password_hash VARCHAR NOT NULL, created_at TIMESTAMP DEFAULT now());
             INSERT INTO users (username, password_hash) VALUES ('old-admin', 'x');",
        )
        .unwrap();
        init_schema(&conn).unwrap();
        assert_eq!(account(&conn, "old-admin").unwrap().unwrap().role, Role::Admin);

        conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('v', 'x', 'viewer')", []).unwrap();
        conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('gone', 'x', 'viewer')", []).unwrap();
        let store = SessionStore::default();
        let (admin, _) = store.create(&conn, "old-admin", Role::Admin).unwrap();
        let (viewer, _) = store.create(&conn, "v", Role::Viewer).unwrap();
        let (gone, _) = store.create(&conn, "gone", Role::Viewer).unwrap();
        store.set_role("v", Role::Admin);
        assert_eq!(store.get(&viewer).unwrap().role, Role::Admin);

        conn.execute("UPDATE users SET role = 'admin' WHERE username = 'v'", []).unwrap();
        conn.execute("UPDATE users SET disabled = true WHERE username = 'old-admin'", []).unwrap();
        conn.execute("DELETE FROM users WHERE username = 'gone'", []).unwrap();
        let reloaded = SessionStore::load(&conn).unwrap();
        assert!(reloaded.get(&admin).is_none(), "disabled account");
        assert!(reloaded.get(&gone).is_none(), "deleted account");
        assert_eq!(reloaded.get(&viewer).unwrap().role, Role::Admin);
    }

    #[test]
    fn recovery_passwords_are_long_and_unambiguous() {
        let a = random_password();
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() && !"0O1lI".contains(c)));
        assert_ne!(a, random_password());
        assert!(check_new_password(&a).is_ok());
    }

    #[test]
    fn repeated_failures_block_the_account_then_the_address() {
        let t = Throttle::default();
        for _ in 0..MAX_PER_ACCOUNT {
            assert!(t.attempt("198.51.100.7", "Admin").is_none());
        }
        assert!(t.attempt("198.51.100.7", "admin").is_some(), "same account, any case");
        assert!(t.attempt("198.51.100.8", "admin").is_none(), "another address isn't blocked");
        // Spraying other usernames from the same address hits the address cap.
        for i in 0..(MAX_PER_ADDRESS - MAX_PER_ACCOUNT) {
            assert!(t.attempt("198.51.100.7", &format!("user{i}")).is_none());
        }
        assert!(t.attempt("198.51.100.7", "someone-new").is_some());
        // A right password takes its attempt back and clears that account.
        t.succeeded("198.51.100.8", "admin");
        for _ in 0..MAX_PER_ACCOUNT {
            assert!(t.attempt("198.51.100.8", "admin").is_none());
            t.succeeded("198.51.100.8", "admin");
        }
        assert!(t.attempt("198.51.100.8", "admin").is_none(), "successes never block");
    }

    // Simultaneous attempts are counted as they arrive, not after their
    // passwords are checked, so no more than the limit get through.
    #[test]
    fn simultaneous_attempts_cannot_pass_the_limit() {
        let t = std::sync::Arc::new(Throttle::default());
        let let_through: usize = (0..30)
            .map(|_| {
                let t = t.clone();
                std::thread::spawn(move || t.attempt("198.51.100.9", "admin").is_none() as usize)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(let_through, MAX_PER_ACCOUNT);
    }

    #[test]
    fn secrets_compare_exactly() {
        assert!(same_secret("abc123", "abc123"));
        assert!(!same_secret("abc123", "abc124"));
        assert!(!same_secret("abc", "abc123"));
    }
}

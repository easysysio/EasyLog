// =============================================================================
// auth.rs — accounts, passwords, sessions and sign-in throttling
//
// The web UI is behind sign-in; the syslog listeners are not affected.
//
//   * Accounts live in `users`, passwords as bcrypt hashes. The first account
//     is created on first run (GUI setup). bcrypt is slow on purpose, so a hash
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
use chrono::{Duration, NaiveDateTime, Utc};
use duckdb::{Connection, params};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

/// How long a session lasts from sign-in.
pub const SESSION_HOURS: i64 = 12;
/// The shortest password a new or changed password may be.
pub const MIN_PASSWORD: usize = 10;
/// bcrypt only reads a password's first 72 bytes, so a longer one would be a
/// promise it can't keep.
pub const MAX_PASSWORD_BYTES: usize = 72;

// ─────────────────────────────────────────────────────────────────────────────
// init_schema(conn)
// Creates the `users`, `sessions` and `app_meta` tables if absent.
// ─────────────────────────────────────────────────────────────────────────────
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            username      VARCHAR PRIMARY KEY,
            password_hash VARCHAR NOT NULL,
            created_at    TIMESTAMP DEFAULT now()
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
    // Sessions used to be a signed cookie, verified with a key kept here; that
    // key now has no use.
    conn.execute("DELETE FROM app_meta WHERE name = 'cookie_key'", [])?;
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
    let username = username.trim();
    if username.is_empty() {
        bail!("username is required");
    }
    if admin_exists(conn)? {
        bail!("an admin account already exists");
    }
    conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        params![username, hash],
    )?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// password_hash(conn, username)
// The stored hash for a username, or None if there is no such account. Cheap:
// the slow comparison is check_password's, done after the lock is released.
// ─────────────────────────────────────────────────────────────────────────────
pub fn password_hash(conn: &Connection, username: &str) -> Result<Option<String>> {
    let mut stmt = conn.prepare("SELECT password_hash FROM users WHERE username = ?")?;
    let mut rows = stmt.query_map(params![username.trim()], |r| r.get::<_, String>(0))?;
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
    // Drops expired sessions from the database and loads the rest.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn load(conn: &Connection) -> Result<SessionStore> {
        let now = Utc::now().naive_utc();
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", params![now])?;
        let mut stmt = conn.prepare("SELECT token_hash, username, csrf, expires_at FROM sessions")?;
        let live = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    Session { username: r.get(1)?, csrf: r.get(2)?, expires_at: r.get(3)? },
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
    pub fn create(&self, conn: &Connection, username: &str) -> Result<(String, Session)> {
        let token = random_hex(32);
        let now = Utc::now().naive_utc();
        let session = Session {
            username: username.to_string(),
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
    #[allow(dead_code)] // used by user management (next stage)
    pub fn end_all_for(&self, conn: &Connection, username: &str) -> Result<usize> {
        conn.execute("DELETE FROM sessions WHERE username = ?", params![username])?;
        let mut live = self.live.write().expect("sessions lock poisoned");
        let before = live.len();
        live.retain(|_, s| s.username != username);
        Ok(before - live.len())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// token_hash(token)
// What the database keeps of a session token: its SHA-256, in hex.
// ─────────────────────────────────────────────────────────────────────────────
fn token_hash(token: &str) -> String {
    to_hex(&Sha256::digest(token.as_bytes()))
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

/// Failed sign-ins remembered per key, to slow guessing down. Two keys are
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
    // Throttle::blocked_for(ip, username)
    // None if a sign-in may be tried now; otherwise how long until it may.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn blocked_for(&self, ip: &str, username: &str) -> Option<StdDuration> {
        let mut failures = self.failures.lock().expect("throttle lock poisoned");
        let now = Instant::now();
        let mut wait = None;
        for (key, max) in [(account_key(ip, username), MAX_PER_ACCOUNT), (ip.to_string(), MAX_PER_ADDRESS)] {
            if let Some(times) = failures.get_mut(&key) {
                while times.front().is_some_and(|t| now.duration_since(*t) >= FAILURE_WINDOW) {
                    times.pop_front();
                }
                if times.len() >= max {
                    let oldest = times[times.len() - max];
                    let left = FAILURE_WINDOW.saturating_sub(now.duration_since(oldest));
                    wait = Some(wait.map_or(left, |w: StdDuration| w.max(left)));
                }
            }
        }
        wait
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Throttle::failed(ip, username)
    // Counts a failed sign-in. Keys with nothing recent are dropped, so the map
    // stays as small as the recent failures.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn failed(&self, ip: &str, username: &str) {
        let mut failures = self.failures.lock().expect("throttle lock poisoned");
        let now = Instant::now();
        failures.retain(|_, times| times.back().is_some_and(|t| now.duration_since(*t) < FAILURE_WINDOW));
        for key in [account_key(ip, username), ip.to_string()] {
            failures.entry(key).or_default().push_back(now);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Throttle::succeeded(ip, username)
    // A correct password clears that account's failures from that address.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn succeeded(&self, ip: &str, username: &str) {
        self.failures
            .lock()
            .expect("throttle lock poisoned")
            .remove(&account_key(ip, username));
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

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn a_session_is_found_by_its_token_and_stored_only_as_a_hash() {
        let conn = conn();
        let store = SessionStore::default();
        let (token, session) = store.create(&conn, "alice").unwrap();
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
    fn sessions_end_by_sign_out_by_account_and_by_expiry() {
        let conn = conn();
        let store = SessionStore::default();
        let (a1, _) = store.create(&conn, "alice").unwrap();
        let (a2, _) = store.create(&conn, "alice").unwrap();
        let (b, _) = store.create(&conn, "bob").unwrap();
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
        assert!(check_new_password(&"x".repeat(73)).is_err());
        assert!(check_new_password("long enough").is_ok());
    }

    #[test]
    fn only_one_first_admin_can_be_created() {
        let conn = conn();
        let hash = hash_password("long enough").unwrap();
        create_first_admin(&conn, "admin", &hash).unwrap();
        assert!(create_first_admin(&conn, "other", &hash).is_err());
        assert_eq!(password_hash(&conn, " admin ").unwrap(), Some(hash));
        assert_eq!(password_hash(&conn, "nobody").unwrap(), None);
    }

    #[test]
    fn repeated_failures_block_the_account_then_the_address() {
        let t = Throttle::default();
        for _ in 0..MAX_PER_ACCOUNT {
            assert!(t.blocked_for("198.51.100.7", "admin").is_none());
            t.failed("198.51.100.7", "Admin");
        }
        assert!(t.blocked_for("198.51.100.7", "admin").is_some(), "same account, any case");
        assert!(t.blocked_for("198.51.100.8", "admin").is_none(), "another address isn't blocked");
        // Spraying other usernames from the same address hits the address cap.
        for i in 0..(MAX_PER_ADDRESS - MAX_PER_ACCOUNT) {
            t.failed("198.51.100.7", &format!("user{i}"));
        }
        assert!(t.blocked_for("198.51.100.7", "someone-new").is_some());
        // A correct password clears only that account's count.
        t.succeeded("198.51.100.8", "admin");
        assert!(t.blocked_for("198.51.100.8", "admin").is_none());
    }

    #[test]
    fn secrets_compare_exactly() {
        assert!(same_secret("abc123", "abc123"));
        assert!(!same_secret("abc123", "abc124"));
        assert!(!same_secret("abc", "abc123"));
    }
}

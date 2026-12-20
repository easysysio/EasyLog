// =============================================================================
// users.rs — managing accounts: add, change role, reset password, disable,
// delete
//
// Every change goes through here, so the rules hold however it is asked for
// (the Users page, the recovery command, a test):
//
//   * a username is 1–64 characters of letters, digits and . _ - @, and two
//     accounts can't differ only in case;
//   * there is always at least one enabled admin: the last one can't be
//     demoted, disabled or deleted;
//   * the account doing the change can't demote, disable or delete itself (the
//     web layer passes it in), so nobody locks themselves out by accident.
//
// Ending the sessions a change should end is the caller's job, since the
// session store isn't the database (see auth::SessionStore).
// =============================================================================

use anyhow::{Result, bail};
use duckdb::{Connection, params};

use crate::auth::Role;

/// The longest username accepted.
pub const MAX_USERNAME: usize = 64;

/// One account, as the Users page lists it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct User {
    pub username: String,
    /// "admin" or "viewer".
    pub role: &'static str,
    pub role_label: &'static str,
    pub disabled: bool,
    /// When it was created, "YYYY-MM-DD HH:MM:SS" in UTC.
    pub created_at: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// check_username(name)
// The username as it will be stored (trimmed), or why it can't be one.
// ─────────────────────────────────────────────────────────────────────────────
pub fn check_username(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("a username is required");
    }
    if name.chars().count() > MAX_USERNAME {
        bail!("a username can be at most {MAX_USERNAME} characters");
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        bail!("a username can only contain letters, digits and . _ - @");
    }
    Ok(name.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// list(conn)
// Every account, admins first, then by name.
// ─────────────────────────────────────────────────────────────────────────────
pub fn list(conn: &Connection) -> Result<Vec<User>> {
    let mut stmt = conn.prepare(
        "SELECT username, coalesce(role, 'admin'), coalesce(disabled, false), \
         coalesce(strftime(created_at, '%Y-%m-%d %H:%M:%S'), '') \
         FROM users ORDER BY coalesce(role, 'admin') = 'admin' DESC, lower(username)",
    )?;
    let users = stmt
        .query_map([], |r| {
            let role = Role::parse(&r.get::<_, String>(1)?).unwrap_or(Role::Viewer);
            Ok(User {
                username: r.get(0)?,
                role: role.as_str(),
                role_label: role.label(),
                disabled: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(users)
}

// ─────────────────────────────────────────────────────────────────────────────
// find(conn, username)
// One account by its exact username, or None.
// ─────────────────────────────────────────────────────────────────────────────
pub fn find(conn: &Connection, username: &str) -> Result<Option<User>> {
    Ok(list(conn)?.into_iter().find(|u| u.username == username))
}

// ─────────────────────────────────────────────────────────────────────────────
// add(conn, username, role, hash)
// Creates an account from a password hash computed beforehand (with the lock
// released). Refuses a bad or taken username, in any case.
// ─────────────────────────────────────────────────────────────────────────────
pub fn add(conn: &Connection, username: &str, role: Role, hash: &str) -> Result<String> {
    let username = check_username(username)?;
    let taken: i64 = conn.query_row(
        "SELECT count(*) FROM users WHERE lower(username) = lower(?)",
        params![username],
        |r| r.get(0),
    )?;
    if taken > 0 {
        bail!("there is already an account called {username}");
    }
    conn.execute(
        "INSERT INTO users (username, password_hash, role, disabled) VALUES (?, ?, ?, false)",
        params![username, hash, role.as_str()],
    )?;
    Ok(username)
}

// ─────────────────────────────────────────────────────────────────────────────
// set_role(conn, username, role, by)
// Changes an account's role. `by` is the account asking: it can't change its
// own role, and the last enabled admin can't stop being one.
// ─────────────────────────────────────────────────────────────────────────────
pub fn set_role(conn: &Connection, username: &str, role: Role, by: &str) -> Result<()> {
    let user = existing(conn, username)?;
    if username == by {
        bail!("you can't change your own role; another admin can");
    }
    if role == Role::Viewer && is_last_admin(conn, &user)? {
        bail!("{username} is the only admin; make someone else an admin first");
    }
    conn.execute("UPDATE users SET role = ? WHERE username = ?", params![role.as_str(), username])?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// set_disabled(conn, username, disabled, by)
// Disables or re-enables an account. A disabled account can't sign in. The
// account asking can't disable itself, and the last enabled admin can't be
// disabled.
// ─────────────────────────────────────────────────────────────────────────────
pub fn set_disabled(conn: &Connection, username: &str, disabled: bool, by: &str) -> Result<()> {
    let user = existing(conn, username)?;
    if disabled && username == by {
        bail!("you can't disable your own account");
    }
    if disabled && is_last_admin(conn, &user)? {
        bail!("{username} is the only admin; make someone else an admin first");
    }
    conn.execute("UPDATE users SET disabled = ? WHERE username = ?", params![disabled, username])?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// set_password_hash(conn, username, hash)
// Replaces an account's password with a hash computed beforehand.
// ─────────────────────────────────────────────────────────────────────────────
pub fn set_password_hash(conn: &Connection, username: &str, hash: &str) -> Result<()> {
    existing(conn, username)?;
    conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", params![hash, username])?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// delete(conn, username, by)
// Deletes an account. The account asking can't delete itself, and the last
// enabled admin can't be deleted.
// ─────────────────────────────────────────────────────────────────────────────
pub fn delete(conn: &Connection, username: &str, by: &str) -> Result<()> {
    let user = existing(conn, username)?;
    if username == by {
        bail!("you can't delete your own account");
    }
    if is_last_admin(conn, &user)? {
        bail!("{username} is the only admin; make someone else an admin first");
    }
    conn.execute("DELETE FROM users WHERE username = ?", params![username])?;
    Ok(())
}

// The account, or an error naming the username that isn't one.
fn existing(conn: &Connection, username: &str) -> Result<User> {
    match find(conn, username)? {
        Some(user) => Ok(user),
        None => bail!("there is no account called {username}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// is_last_admin(conn, user)
// Whether `user` is an enabled admin and no other enabled admin exists — the
// account that must not lose its admin powers.
// ─────────────────────────────────────────────────────────────────────────────
fn is_last_admin(conn: &Connection, user: &User) -> Result<bool> {
    if user.role != "admin" || user.disabled {
        return Ok(false);
    }
    let others: i64 = conn.query_row(
        "SELECT count(*) FROM users WHERE coalesce(role, 'admin') = 'admin' \
         AND NOT coalesce(disabled, false) AND username <> ?",
        params![user.username],
        |r| r.get(0),
    )?;
    Ok(others == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth;

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        auth::init_schema(&conn).unwrap();
        auth::create_first_admin(&conn, "root-admin", "hash").unwrap();
        conn
    }

    fn role_of(conn: &Connection, name: &str) -> &'static str {
        find(conn, name).unwrap().unwrap().role
    }

    #[test]
    fn usernames_are_checked_and_unique_in_any_case() {
        assert_eq!(check_username("  jane.roe@corp ").unwrap(), "jane.roe@corp");
        assert!(check_username("").is_err());
        assert!(check_username("has space").is_err());
        assert!(check_username("<script>").is_err());
        assert!(check_username(&"a".repeat(65)).is_err());
        let conn = conn();
        add(&conn, "alice", Role::Viewer, "h").unwrap();
        assert!(add(&conn, "Alice", Role::Admin, "h").is_err());
        let names: Vec<_> = list(&conn).unwrap().into_iter().map(|u| (u.username, u.role)).collect();
        assert_eq!(names, vec![("root-admin".into(), "admin"), ("alice".into(), "viewer")]);
    }

    #[test]
    fn there_is_always_an_enabled_admin() {
        let conn = conn();
        add(&conn, "bob", Role::Viewer, "h").unwrap();
        // The only admin can't be demoted, disabled or deleted — by anyone.
        assert!(set_role(&conn, "root-admin", Role::Viewer, "bob").is_err());
        assert!(set_disabled(&conn, "root-admin", true, "bob").is_err());
        assert!(delete(&conn, "root-admin", "bob").is_err());
        // With a second admin, the first can go.
        set_role(&conn, "bob", Role::Admin, "root-admin").unwrap();
        set_role(&conn, "root-admin", Role::Viewer, "bob").unwrap();
        assert_eq!(role_of(&conn, "root-admin"), "viewer");
        // A disabled admin doesn't count as the one that's left.
        set_role(&conn, "root-admin", Role::Admin, "bob").unwrap();
        set_disabled(&conn, "root-admin", true, "bob").unwrap();
        assert!(delete(&conn, "bob", "root-admin").is_err());
    }

    #[test]
    fn nobody_can_demote_disable_or_delete_themselves() {
        let conn = conn();
        add(&conn, "second", Role::Admin, "h").unwrap();
        assert!(set_role(&conn, "second", Role::Viewer, "second").is_err());
        assert!(set_disabled(&conn, "second", true, "second").is_err());
        assert!(delete(&conn, "second", "second").is_err());
        // Re-enabling yourself is harmless (and only the recovery path does it).
        assert!(set_disabled(&conn, "second", false, "second").is_ok());
    }

    #[test]
    fn changes_apply_and_unknown_accounts_are_named() {
        let conn = conn();
        add(&conn, "carol", Role::Viewer, "old").unwrap();
        set_password_hash(&conn, "carol", "new").unwrap();
        assert_eq!(auth::account(&conn, "carol").unwrap().unwrap().password_hash, "new");
        set_disabled(&conn, "carol", true, "root-admin").unwrap();
        assert!(auth::account(&conn, "carol").unwrap().unwrap().disabled);
        delete(&conn, "carol", "root-admin").unwrap();
        assert!(find(&conn, "carol").unwrap().is_none());
        let err = set_password_hash(&conn, "carol", "x").unwrap_err().to_string();
        assert_eq!(err, "there is no account called carol");
    }
}

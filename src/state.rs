// =============================================================================
// state.rs — shared application state
//
// Bundles the loaded config, the log-type registry, the DuckDB writer connection
// (under a mutex) and the pages' read connections, the in-memory source routing
// map (under an RwLock), and the Tera template engine into a single `AppState`,
// shared as an Arc across the syslog listeners and the Axum web server.
// =============================================================================

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};

use axum::extract::FromRef;
use duckdb::Connection;
use tera::Tera;

use crate::auth;
use crate::config::Config;
use crate::logtype::{NavCategory, Registry};
use crate::sources::{self, Source};
use crate::storage;

// Process-wide shared state. The DuckDB writer connection is guarded by a std
// Mutex; the source map by an RwLock (read on every packet, written on UI
// edits). Neither lock is ever held across an await point, and slow database
// work runs on blocking threads (see web::blocking).
pub struct AppState {
    pub config: Config,
    pub registry: Registry,
    /// The connection every write goes through.
    pub db: Mutex<Connection>,
    /// The connections dashboards read through (see storage::ReadPool).
    pub reader: storage::ReadPool,
    pub sources: RwLock<HashMap<String, Source>>,
    pub tera: Tera,
    /// Navigation model derived from the registry at startup: categories and the
    /// dashboards under them. The registry is fixed at compile time, so this is
    /// built once and handed to every page.
    pub nav: Vec<NavCategory>,
    /// Live sign-in sessions (see auth.rs).
    pub sessions: auth::SessionStore,
    /// Recent failed sign-ins, for throttling (see auth.rs).
    pub throttle: auth::Throttle,
    /// True until the admin account is created (first-run setup).
    pub needs_setup: AtomicBool,
}

// Router state: a local wrapper around the shared AppState, from which handlers
// take the Arc<AppState> via FromRef.
#[derive(Clone)]
pub struct WebState(pub Arc<AppState>);

impl FromRef<WebState> for Arc<AppState> {
    fn from_ref(s: &WebState) -> Self {
        s.0.clone()
    }
}

impl AppState {
    // ─────────────────────────────────────────────────────────────────────────
    // AppState::reload_sources()
    // Rebuilds the in-memory source routing map from DuckDB. Called after every
    // add/remove so the syslog router sees changes immediately.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn reload_sources(&self) -> anyhow::Result<()> {
        let map = {
            let conn = self.db.lock().expect("db mutex poisoned");
            sources::load_map(&conn)?
        };
        *self.sources.write().expect("sources lock poisoned") = map;
        Ok(())
    }
}

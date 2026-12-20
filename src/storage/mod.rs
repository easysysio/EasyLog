// =============================================================================
// storage/mod.rs — DuckDB connection management
//
// Opens the embedded DuckDB database used to store parsed log rows. One
// connection, behind a mutex in AppState, does every write: ingestion, sources,
// accounts and sessions. The pages read through a small ReadPool of further
// connections to the same database, so a slow page never makes ingestion wait
// and ingestion never makes a page wait (DuckDB gives each its own consistent
// view). Per-log-type schemas are created via Registry::init_all.
// =============================================================================

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result};
use duckdb::Connection;

/// How many connections the pages read through. Each query already runs on
/// DuckDB's own threads, so a couple is enough to keep one slow page from
/// holding up the others.
pub const READERS: usize = 2;

/// Connections the web pages read through (see the file header).
pub struct ReadPool {
    conns: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

impl ReadPool {
    // ─────────────────────────────────────────────────────────────────────────
    // ReadPool::new(conn, size)
    // Opens `size` more connections to the database `conn` is connected to.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn new(conn: &Connection, size: usize) -> Result<ReadPool> {
        let conns = (0..size.max(1))
            .map(|_| conn.try_clone().map(Mutex::new))
            .collect::<Result<Vec<_>, _>>()
            .context("opening the read connections")?;
        Ok(ReadPool { conns, next: AtomicUsize::new(0) })
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ReadPool::get()
    // A free connection if there is one; otherwise waits for the next in turn.
    // Blocks, so it belongs on a blocking thread (see web::blocking).
    // ─────────────────────────────────────────────────────────────────────────
    pub fn get(&self) -> MutexGuard<'_, Connection> {
        for conn in &self.conns {
            if let Ok(guard) = conn.try_lock() {
                return guard;
            }
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        self.conns[i].lock().expect("read connection mutex poisoned")
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// open(path, memory_limit, threads)
// Opens (creating if needed) the DuckDB database at `path` and applies memory /
// thread limits. DuckDB otherwise sizes its buffer pool to ~80% of system RAM
// and keeps it, so an unbounded EasyLog can appear to "leak" hundreds of MB.
// ─────────────────────────────────────────────────────────────────────────────
pub fn open(path: &str, memory_limit: &str, threads: u16) -> Result<Connection> {
    let conn = Connection::open(path).with_context(|| format!("opening DuckDB at {path}"))?;

    let memory_limit = memory_limit.trim();
    if !memory_limit.is_empty() {
        // Strip quotes so the value can't break out of the SET statement.
        let clean = memory_limit.replace(['\'', '"', ';'], "");
        conn.execute_batch(&format!("SET memory_limit='{clean}';"))
            .with_context(|| format!("setting DuckDB memory_limit to {clean}"))?;
    }
    if threads > 0 {
        conn.execute_batch(&format!("SET threads={threads};"))
            .context("setting DuckDB thread count")?;
    }
    Ok(conn)
}

// =============================================================================
// web/rawview.rs — the original log lines behind a dashboard
//
// Every log type stores the line it parsed, so a dashboard can always show its
// evidence: filter to what you're investigating, then switch to Raw and read the
// actual lines, newest first. The view is a mode of the dashboard rather than a
// page of its own — it reuses the caller's WHERE clause and bound values, so the
// time range, every drill-down filter and the search term all still apply, and
// `?view=raw` in the URL keeps it shareable.
//
// Two entry points share that clause:
//   render    the on-screen table, newest first, `limit` lines at a time
//   download  the same lines as a .log file, streamed
//
// The download reads in batches, each continuing from the last line the one
// before it read (by timestamp, then row id), so every batch costs the same
// and lines arriving meanwhile can't shift the batches into repeating or
// skipping lines. It reads through the pages' own connections and lets go of
// one between batches, so a long export doesn't hold up the other pages.
// =============================================================================

use std::sync::Arc;

use axum::body::Body;
use axum::http::header;
use axum::response::{Html, IntoResponse, Response};
use duckdb::params_from_iter;
use duckdb::types::Value;
use serde::Serialize;

use super::AppError;
use crate::state::AppState;

/// How many lines a page shows, and how many "Load more" adds.
pub(crate) const PAGE: usize = 200;

// Rows are read in chunks for the download so the DB lock can be released
// between them.
const EXPORT_BATCH: usize = 5_000;

// A hard stop for an export, so a filter that matches everything can't stream
// for hours. The file says so when it is reached.
const EXPORT_MAX: usize = 500_000;

// One line as shown in the table.
#[derive(Serialize)]
struct RawRow {
    ts: String,
    line: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// render(state, ctx, table, where_clause, vals, limit)
// Renders the raw-lines table into `ctx` (which the caller has already filled
// with the shared dashboard furniture: nav, chips, range and search) and returns
// the page. One extra row is fetched to tell whether more exist.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn render(
    state: &Arc<AppState>,
    mut ctx: tera::Context,
    table: &str,
    where_clause: &str,
    vals: &[Value],
    limit: usize,
) -> Result<Html<String>, AppError> {
    let conn = state.reader.get();
    let sql = format!(
        "SELECT CAST(ts AS VARCHAR), raw FROM {table} {where_clause} \
         ORDER BY ts DESC LIMIT {}",
        limit + 1
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows: Vec<RawRow> = stmt
        .query_map(params_from_iter(vals.iter()), |r| {
            Ok(RawRow {
                ts: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                line: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    drop(conn);

    let has_more = rows.len() > limit;
    rows.truncate(limit);

    ctx.insert("raw_rows", &rows);
    ctx.insert("raw_shown", &rows.len());
    ctx.insert("raw_has_more", &has_more);
    Ok(Html(state.tera.render("raw.html", &ctx)?))
}

// ─────────────────────────────────────────────────────────────────────────────
// download(state, table, where_clause, vals, filename)
// Streams every matching line, newest first, as a plain .log attachment, read
// EXPORT_BATCH rows at a time (see batch_sql). Only lines received before the
// download started are included: newer ones have later timestamps than the
// first batch and are never reached.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn download(
    state: &Arc<AppState>,
    table: &str,
    where_clause: &str,
    vals: &[Value],
    filename: String,
) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
    let state = state.clone();
    let table = table.to_string();
    let where_clause = where_clause.to_string();
    let vals = vals.to_vec();

    // Blocking DuckDB work belongs off the async runtime's worker threads.
    tokio::task::spawn_blocking(move || {
        let mut sent = 0usize;
        // Where the previous batch stopped: its last line's timestamp and row id.
        let mut after: Option<(String, i64)> = None;
        loop {
            let read = {
                let conn = state.reader.get();
                read_batch(&conn, &table, &where_clause, &vals, after.as_ref())
            }; // connection released here, before anything is sent
            let batch = match read {
                Ok(batch) => batch,
                Err(e) => {
                    tracing::error!("raw export failed: {e:#}");
                    break;
                }
            };
            let Some(last) = batch.last() else { break };
            after = Some((last.ts.clone(), last.rowid));
            let full = batch.len() == EXPORT_BATCH;
            sent += batch.len();
            let text: String = batch.iter().map(|r| format!("{} {}\n", r.ts, r.line)).collect();
            if tx.blocking_send(Ok(text)).is_err() {
                // The client went away mid-download.
                return;
            }
            if !full {
                break;
            }
            if sent >= EXPORT_MAX {
                let _ = tx.blocking_send(Ok(format!(
                    "# truncated: export limit of {EXPORT_MAX} lines reached — narrow the filters for the rest\n"
                )));
                break;
            }
        }
        tracing::info!("raw export: {sent} line(s) from {table}");
    });

    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)),
    )
        .into_response()
}

// One exported line, with what the next batch needs to continue after it.
struct ExportRow {
    ts: String,
    rowid: i64,
    line: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// batch_sql(table, where_clause, continuing)
// The query for one export batch: newest first, ties in time broken by row id,
// and — when `continuing` — only rows that sort after the previous batch's
// last one, whose timestamp and row id are bound after the filter's values.
// ─────────────────────────────────────────────────────────────────────────────
fn batch_sql(table: &str, where_clause: &str, continuing: bool) -> String {
    let mut clause = where_clause.trim().to_string();
    if continuing {
        let after = "(ts < CAST(? AS TIMESTAMP) OR (ts = CAST(? AS TIMESTAMP) AND rowid < ?))";
        clause = if clause.is_empty() { format!("WHERE {after}") } else { format!("{clause} AND {after}") };
    }
    format!(
        "SELECT CAST(ts AS VARCHAR), rowid, raw FROM {table} {clause} \
         ORDER BY ts DESC, rowid DESC LIMIT {EXPORT_BATCH}"
    )
}

// Reads one export batch (see batch_sql).
fn read_batch(
    conn: &duckdb::Connection,
    table: &str,
    where_clause: &str,
    vals: &[Value],
    after: Option<&(String, i64)>,
) -> anyhow::Result<Vec<ExportRow>> {
    let mut bound = vals.to_vec();
    if let Some((ts, rowid)) = after {
        bound.extend([Value::Text(ts.clone()), Value::Text(ts.clone()), Value::BigInt(*rowid)]);
    }
    let mut stmt = conn.prepare(&batch_sql(table, where_clause, after.is_some()))?;
    let rows = stmt
        .query_map(params_from_iter(bound.iter()), |r| {
            Ok(ExportRow {
                ts: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                rowid: r.get(1)?,
                line: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

// Names the download after the log type and the moment it was taken, so several
// exports don't collide in a downloads folder.
pub(crate) fn filename(table: &str) -> String {
    format!("easylog-{table}-{}.log", chrono::Utc::now().format("%Y%m%d-%H%M%S"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Batches continue strictly after the last row read, so rows that share a
    // timestamp are neither repeated nor skipped, and the filter's own values
    // stay first.
    #[test]
    fn export_batches_continue_without_repeats_or_gaps() {
        let conn = duckdb::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE t (ts TIMESTAMP, raw VARCHAR, kind VARCHAR);
             INSERT INTO t SELECT TIMESTAMP '2026-12-01 00:00:00' + to_seconds(i // 7), 'line ' || i, \
               CASE WHEN i % 2 = 0 THEN 'a' ELSE 'b' END FROM range(12000) r(i);",
        )
        .unwrap();
        let filter = "WHERE kind = ?";
        let vals = vec![Value::Text("a".into())];
        let mut seen = Vec::new();
        let mut after: Option<(String, i64)> = None;
        loop {
            let batch = read_batch(&conn, "t", filter, &vals, after.as_ref()).unwrap();
            let Some(last) = batch.last() else { break };
            after = Some((last.ts.clone(), last.rowid));
            let full = batch.len() == EXPORT_BATCH;
            seen.extend(batch.into_iter().map(|r| r.line));
            if !full {
                break;
            }
        }
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(seen.len(), 6000);
        assert_eq!(unique.len(), 6000);
        assert!(batch_sql("t", "", true).starts_with("SELECT") && batch_sql("t", "", true).contains("WHERE (ts <"));
    }
}

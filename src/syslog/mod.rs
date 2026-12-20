// =============================================================================
// syslog/mod.rs — UDP + TCP syslog listeners and async ingestion pipeline
//
// Binds both UDP and TCP on the configured syslog port, decodes each incoming
// message's RFC3164/RFC5424 envelope (via syslog_loose), and routes it to a log
// type by source IP (per the in-memory source map). To keep the UDP recv loop
// from stalling under bursts, receiving is decoupled from writing: the hot path
// only parses + enqueues a small work item onto a bounded channel (no DB lock),
// and a dedicated background writer task drains the channel and inserts rows in
// batches under a single transaction. Unroutable/unparseable messages are
// logged and dropped; channel overflow drops with a throttled warning. TCP
// lines longer than MAX_TCP_LINE are dropped too, so one sender can't make a
// connection buffer an unbounded line in memory.
// =============================================================================

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use chrono::Utc;
use socket2::{Domain, Protocol, Socket, Type};
use syslog_loose::{Variant, parse_message};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use crate::logtype::Meta;
use crate::state::AppState;

// Capacity of the receive→write channel. Large enough to absorb a burst while
// the writer catches up; bounded so a runaway sender cannot exhaust memory.
const CHANNEL_CAPACITY: usize = 100_000;

// Maximum number of work items folded into a single write transaction.
const BATCH_MAX: usize = 1024;

// Target size for the UDP socket receive buffer. A bigger kernel buffer gives
// the recv loop more slack to drain a burst before the kernel drops datagrams.
// This is a secondary mitigation — the primary fix is decoupling receive from
// write (above). On Linux a plain SO_RCVBUF request is clamped to
// net.core.rmem_max (commonly ~208 KiB); we use SO_RCVBUFFORCE to bypass that
// clamp when privileged (a :514 listener normally is), and the granted size is
// logged at startup so an unprivileged deploy can see it must raise rmem_max.
const UDP_RECV_BUFFER_BYTES: usize = 8 * 1024 * 1024;

// Longest TCP syslog line accepted, matching the largest possible UDP message.
// Without a cap a connection would buffer a line until it ended, however big,
// so a sender could make EasyLog hold any amount of memory. Longer lines are
// dropped, counted as "too long" in the ingest summary, and the connection
// carries on with the next line. Real access-log lines are a few KiB.
const MAX_TCP_LINE: usize = 64 * 1024;

// Most TCP connections open at once. Every connection holds a file handle, and
// running out of them used to stop EasyLog, so connections beyond this are
// closed straight away. Each sender normally keeps one open.
const MAX_TCP_CONNECTIONS: usize = 512;

// A TCP connection that sends nothing for this long is closed; a sender
// reconnects when it next has something to send.
const TCP_IDLE: std::time::Duration = std::time::Duration::from_secs(15 * 60);

// How long the TCP listener waits after a failed accept (for example out of
// file handles) before accepting again, instead of giving up.
const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(200);

// Count of work items dropped because the channel was full. Used to emit a
// throttled warning rather than one log line per dropped packet.
static DROPPED: AtomicU64 = AtomicU64::new(0);

// Ingest counters, reported as a periodic summary in easylog.log. Per-message
// logging would be unusable at syslog volumes, but "how much is arriving and how
// much is being thrown away, and why" is exactly what an operator needs.
static RECEIVED: AtomicU64 = AtomicU64::new(0);
static STORED: AtomicU64 = AtomicU64::new(0);
static UNPARSED: AtomicU64 = AtomicU64::new(0);
static NO_SOURCE: AtomicU64 = AtomicU64::new(0);
static TOO_LONG: AtomicU64 = AtomicU64::new(0);
// TCP connections closed on arrival: from an address that isn't a source, or
// over MAX_TCP_CONNECTIONS.
static REFUSED: AtomicU64 = AtomicU64::new(0);

// How often the summary is written.
const STATS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

// ─────────────────────────────────────────────────────────────────────────────
// report_stats()
// Logs one ingest summary per interval, and stays quiet when nothing arrived so
// an idle collector doesn't fill its log with zeroes.
// ─────────────────────────────────────────────────────────────────────────────
async fn report_stats() {
    let mut last = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    loop {
        tokio::time::sleep(STATS_INTERVAL).await;
        let now = (
            RECEIVED.load(Ordering::Relaxed),
            STORED.load(Ordering::Relaxed),
            UNPARSED.load(Ordering::Relaxed),
            NO_SOURCE.load(Ordering::Relaxed),
            DROPPED.load(Ordering::Relaxed),
            TOO_LONG.load(Ordering::Relaxed),
            REFUSED.load(Ordering::Relaxed),
        );
        let (received, stored, unparsed, no_source, dropped, too_long, refused) = (
            now.0 - last.0,
            now.1 - last.1,
            now.2 - last.2,
            now.3 - last.3,
            now.4 - last.4,
            now.5 - last.5,
            now.6 - last.6,
        );
        last = now;
        if received == 0 && no_source == 0 && too_long == 0 && refused == 0 {
            continue;
        }
        tracing::info!(
            "ingest: received {received}, stored {stored}, unparsed {unparsed}, \
             unknown source {no_source}, queue-full drops {dropped}, \
             too long {too_long}, refused TCP connections {refused} (last {}s)",
            STATS_INTERVAL.as_secs()
        );
    }
}

// A unit of work handed from a receive loop to the writer task: which log type
// to route to, the raw MSG body, and the syslog envelope metadata. Owns its
// data so it can cross the channel without borrowing from the recv buffer.
struct WorkItem {
    type_name: String,
    raw: String,
    meta: Meta,
}

// ─────────────────────────────────────────────────────────────────────────────
// serve(state)
// Spawns the background writer task and the UDP and TCP listeners, wiring them
// together with a bounded mpsc channel, and runs until one of them errors.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn serve(state: Arc<AppState>) -> Result<()> {
    let addr = (state.config.syslog_bind.clone(), state.config.syslog_port);

    // Receive loops are producers; the writer task is the sole consumer.
    let (tx, rx) = mpsc::channel::<WorkItem>(CHANNEL_CAPACITY);

    let writer = tokio::spawn(writer_task(state.clone(), rx));
    // Periodic ingest summary for easylog.log; runs for the life of the process.
    tokio::spawn(report_stats());
    let udp = tokio::spawn(serve_udp(state.clone(), addr.clone(), tx.clone()));
    let tcp = tokio::spawn(serve_tcp(state.clone(), addr, tx));

    // If any of the three tasks finishes (always an error in steady state),
    // surface it and shut down.
    tokio::select! {
        r = udp => r??,
        r = tcp => r??,
        r = writer => r??,
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// serve_udp(state, addr, tx)
// Receives datagrams in a loop; each datagram is one syslog message. The socket
// is built via socket2 so its receive buffer can be enlarged before binding.
// The loop only parses + enqueues — it never touches the DB — so it can drain
// the socket as fast as the kernel delivers packets.
// ─────────────────────────────────────────────────────────────────────────────
async fn serve_udp(state: Arc<AppState>, addr: (String, u16), tx: mpsc::Sender<WorkItem>) -> Result<()> {
    let sock = bind_udp(&addr).await?;
    tracing::info!("syslog UDP listening on {}:{}", addr.0, addr.1);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let line = String::from_utf8_lossy(&buf[..n]).into_owned();
        enqueue(&state, &tx, peer.ip(), &line);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// bind_udp(addr)
// Builds a UDP socket with an enlarged SO_RCVBUF and binds it, returning it as a
// tokio UdpSocket. Resolving and binding via socket2 lets us set the receive
// buffer (a burst-drop mitigation) that tokio's UdpSocket::bind does not expose.
// ─────────────────────────────────────────────────────────────────────────────
async fn bind_udp(addr: &(String, u16)) -> Result<UdpSocket> {
    let sock_addr: SocketAddr = (addr.0.as_str(), addr.1)
        .to_socket_addrs()
        .with_context(|| format!("resolving syslog bind {}:{}", addr.0, addr.1))?
        .next()
        .with_context(|| format!("no address for syslog bind {}:{}", addr.0, addr.1))?;

    let sock = Socket::new(Domain::for_address(sock_addr), Type::DGRAM, Some(Protocol::UDP))?;
    configure_recv_buffer(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&sock_addr.into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

// ─────────────────────────────────────────────────────────────────────────────
// configure_recv_buffer(sock)
// Best-effort enlargement of the UDP receive buffer. On Linux a plain SO_RCVBUF
// is clamped to net.core.rmem_max, so we first try SO_RCVBUFFORCE (bypasses the
// clamp, needs CAP_NET_ADMIN — a privileged :514 listener has it) and fall back
// to the portable setter otherwise. The size the kernel actually granted is
// logged so an unprivileged deploy can tell its request was truncated. Never
// fatal: a small buffer only weakens the secondary burst mitigation.
// ─────────────────────────────────────────────────────────────────────────────
fn configure_recv_buffer(sock: &Socket) {
    // Linux: try the forced setter first; everywhere else go straight to the
    // portable SO_RCVBUF. `forced` records whether the bypass succeeded.
    let forced = {
        #[cfg(target_os = "linux")]
        {
            set_recv_buffer_force(sock, UDP_RECV_BUFFER_BYTES).is_ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    };

    if !forced && let Err(e) = sock.set_recv_buffer_size(UDP_RECV_BUFFER_BYTES) {
        tracing::warn!("could not set UDP recv buffer to {UDP_RECV_BUFFER_BYTES} bytes: {e}");
    }

    // Report what the kernel granted (Linux reports the doubled bookkeeping
    // value). A figure far below the request means rmem_max needs raising.
    match sock.recv_buffer_size() {
        Ok(granted) => tracing::info!(
            "UDP recv buffer: {} KiB granted (requested {} KiB{})",
            granted / 1024,
            UDP_RECV_BUFFER_BYTES / 1024,
            if forced { ", forced" } else { "" },
        ),
        Err(e) => tracing::debug!("could not read back UDP recv buffer size: {e}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// set_recv_buffer_force(sock, bytes) — Linux only
// Sets SO_RCVBUFFORCE via a raw setsockopt, bypassing the net.core.rmem_max
// clamp that limits the portable SO_RCVBUF. Returns the OS error (e.g. EPERM
// when the process lacks CAP_NET_ADMIN) so the caller can fall back.
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(target_os = "linux")]
fn set_recv_buffer_force(sock: &Socket, bytes: usize) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let val = bytes as libc::c_int;
    // SAFETY: `sock` owns a valid fd for the duration of this call; we pass a
    // correctly sized c_int option value, as SO_RCVBUFFORCE expects.
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// serve_tcp(state, addr, tx)
// Accepts TCP syslog connections and reads newline-framed messages from each.
// Only registered sources get a connection: any other address is closed on
// arrival, as are connections beyond MAX_TCP_CONNECTIONS, so nobody can hold
// EasyLog's file handles. A failed accept is logged and retried after a pause;
// it used to end the listener, and with it the whole process. Idle connections
// close after TCP_IDLE.
// ─────────────────────────────────────────────────────────────────────────────
async fn serve_tcp(state: Arc<AppState>, addr: (String, u16), tx: mpsc::Sender<WorkItem>) -> Result<()> {
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("syslog TCP listening on {}:{}", addr.0, addr.1);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNECTIONS));
    let mut accept_errors = 0u64;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                accept_errors += 1;
                if accept_errors % 100 == 1 {
                    tracing::warn!("syslog TCP accept failed ({accept_errors} so far): {e}");
                }
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let ip = peer.ip().to_canonical();
        if !is_source(&state, ip) {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("refused TCP syslog from {ip}: not a source");
            continue; // dropping the stream closes it
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            let n = REFUSED.fetch_add(1, Ordering::Relaxed) + 1;
            if n % 100 == 1 {
                tracing::warn!("syslog TCP: {MAX_TCP_CONNECTIONS} connections already open; refusing more");
            }
            continue;
        };
        let state = state.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let _slot = slot; // held for the life of the connection
            let mut reader = BufReader::new(stream);
            let mut buf = Vec::new();
            loop {
                let next = tokio::time::timeout(TCP_IDLE, read_line(&mut reader, &mut buf, MAX_TCP_LINE)).await;
                match next {
                    Ok(Ok(TcpLine::Message(line))) => enqueue(&state, &tx, ip, &line),
                    Ok(Ok(TcpLine::TooLong)) => {
                        TOO_LONG.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!("dropped a TCP line over {MAX_TCP_LINE} bytes from {ip}");
                    }
                    Ok(Ok(TcpLine::End)) => break,
                    Ok(Err(e)) => {
                        tracing::debug!("tcp read error from {ip}: {e}");
                        break;
                    }
                    Err(_) => {
                        tracing::debug!("closing idle TCP connection from {ip}");
                        break;
                    }
                }
            }
        });
    }
}

// Whether `ip` is a registered source.
fn is_source(state: &AppState, ip: IpAddr) -> bool {
    state.sources.read().expect("sources lock poisoned").contains_key(&ip.to_string())
}

// One result of read_line: a line, a line dropped for being over the limit, or
// the end of the connection.
#[derive(Debug, PartialEq)]
enum TcpLine {
    Message(String),
    TooLong,
    End,
}

// ─────────────────────────────────────────────────────────────────────────────
// read_line(reader, buf, max)
// Reads the next newline-terminated line, holding at most `max` bytes of it.
// A longer line is skipped to its newline and reported as TooLong, so memory
// stays bounded and the next line is read normally. Like tokio's lines(), it
// strips a trailing "\r" and returns a final unterminated line. Invalid UTF-8
// is replaced rather than ending the connection, as on UDP.
// ─────────────────────────────────────────────────────────────────────────────
async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<TcpLine> {
    buf.clear();
    let mut too_long = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if too_long {
                TcpLine::TooLong
            } else if buf.is_empty() {
                TcpLine::End
            } else {
                TcpLine::Message(to_line(buf))
            });
        }
        let (part, used, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (&chunk[..i], i + 1, true),
            None => (chunk, chunk.len(), false),
        };
        if !too_long {
            if buf.len() + part.len() > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(part);
            }
        }
        reader.consume(used);
        if done {
            return Ok(if too_long { TcpLine::TooLong } else { TcpLine::Message(to_line(buf)) });
        }
    }
}

// The bytes of one line as text, without a trailing "\r" (CRLF senders).
fn to_line(buf: &[u8]) -> String {
    let bytes = buf.strip_suffix(b"\r").unwrap_or(buf);
    String::from_utf8_lossy(bytes).into_owned()
}

// ─────────────────────────────────────────────────────────────────────────────
// enqueue(state, tx, ip, line)
// Resolves the log type by source IP (via the in-memory source map, under a
// short read lock), parses the syslog envelope, and pushes a WorkItem onto the
// writer channel. Never locks the DB. If the channel is full, the item is
// dropped and a throttled warning is emitted (back-pressure without stalling the
// recv loop).
// ─────────────────────────────────────────────────────────────────────────────
fn enqueue(state: &Arc<AppState>, tx: &mpsc::Sender<WorkItem>, ip: IpAddr, line: &str) {
    RECEIVED.fetch_add(1, Ordering::Relaxed);
    // An IPv4 sender reaching a dual-stack socket shows up as ::ffff:a.b.c.d;
    // sources are stored in canonical form, so compare like with like.
    let ip_str = ip.to_canonical().to_string();

    let type_name = {
        let map = state.sources.read().expect("sources lock poisoned");
        map.get(&ip_str).map(|s| s.log_type.clone())
    };
    let Some(type_name) = type_name else {
        NO_SOURCE.fetch_add(1, Ordering::Relaxed);
        tracing::debug!("no source configured for {ip_str}; dropping");
        return;
    };

    let (raw, meta) = envelope(line, ip_str);
    let item = WorkItem { type_name, raw, meta };

    if tx.try_send(item).is_err() {
        // Full channel (or closed): count the drop and warn occasionally so a
        // sustained overload does not produce one log line per packet.
        let n = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 1000 == 1 {
            tracing::warn!("syslog write channel full; dropped {n} message(s) so far");
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// envelope(line, source_ip)
// Splits one received line into what a log type's ingest() is handed: the
// message as the syslog parser cut it out (`raw`), and the envelope (`Meta`)
// with the hostname, the tag, and the body with its tag put back. received_at
// is stamped here, at receive time. Also used by tests, so parsers are tested
// against exactly what real traffic gives them.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn envelope(line: &str, source_ip: String) -> (String, Meta) {
    let msg = parse_message(line, Variant::Either);
    let hostname = msg.hostname.map(|h| h.to_string());

    // Rebuild what followed the syslog header by slicing the original line from
    // where the tag starts — searching after the hostname so a host and tag with
    // the same name can't confuse it. Falls back to the stripped message.
    let tag = msg.appname.map(|a| a.to_string());
    let body = {
        let after_host = hostname
            .as_ref()
            .and_then(|h| line.find(h.as_str()).map(|i| i + h.len()))
            .unwrap_or(0);
        tag.as_ref()
            .and_then(|t| line[after_host..].find(t.as_str()).map(|i| line[after_host + i..].to_string()))
            .unwrap_or_else(|| msg.msg.to_string())
    };

    let meta = Meta {
        source_ip,
        hostname,
        tag,
        body,
        received_at: Utc::now(),
    };
    (msg.msg.to_string(), meta)
}

// ─────────────────────────────────────────────────────────────────────────────
// writer_task(state, rx)
// The sole DB writer. Blocks for the next work item, then greedily drains up to
// BATCH_MAX items already waiting in the channel and flushes them in a single
// transaction — amortizing the DB lock and DuckDB's per-statement commit cost
// across the whole batch. The flush runs on a blocking thread, so waiting for
// the database never holds up the async threads that receive syslog. Runs
// until the channel is closed (all senders gone).
// ─────────────────────────────────────────────────────────────────────────────
async fn writer_task(state: Arc<AppState>, mut rx: mpsc::Receiver<WorkItem>) -> Result<()> {
    let mut batch: Vec<WorkItem> = Vec::with_capacity(BATCH_MAX);
    loop {
        // Wait for at least one item; None means every sender has dropped.
        let Some(first) = rx.recv().await else {
            tracing::info!("syslog write channel closed; writer task exiting");
            return Ok(());
        };
        batch.push(first);

        // Fold in whatever else is already queued, up to the batch ceiling.
        while batch.len() < BATCH_MAX {
            match rx.try_recv() {
                Ok(item) => batch.push(item),
                Err(_) => break,
            }
        }

        let flushing = state.clone();
        let mut full = std::mem::take(&mut batch);
        batch = tokio::task::spawn_blocking(move || {
            flush_batch(&flushing, &mut full);
            full
        })
        .await?;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// flush_batch(state, batch)
// Inserts every item in `batch` into its log type's storage under a single DB
// lock, wrapped in one transaction so the cost of acquiring the lock and
// committing is paid once for the whole batch. Clears `batch` when done. A
// failed transaction is logged and the batch dropped (best-effort ingestion).
// ─────────────────────────────────────────────────────────────────────────────
fn flush_batch(state: &Arc<AppState>, batch: &mut Vec<WorkItem>) {
    if batch.is_empty() {
        return;
    }

    let conn = state.db.lock().expect("db mutex poisoned");
    if let Err(e) = conn.execute_batch("BEGIN TRANSACTION") {
        tracing::error!("failed to begin write transaction: {e:#}");
        batch.clear();
        return;
    }

    for item in batch.iter() {
        let Some(log_type) = state.registry.get(&item.type_name) else {
            tracing::warn!("source maps to unknown log type '{}'", item.type_name);
            continue;
        };
        match log_type.ingest(&item.raw, &item.meta, &conn) {
            Ok(true) => {
                STORED.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false) => {
                UNPARSED.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("{} line did not parse: {}", item.type_name, item.raw);
            }
            Err(e) => tracing::error!("{} ingest failed: {e:#}", item.type_name),
        }
    }

    if let Err(e) = conn.execute_batch("COMMIT") {
        tracing::error!("failed to commit write transaction: {e:#}");
        // Try to roll back so the connection is not left mid-transaction.
        let _ = conn.execute_batch("ROLLBACK");
    }

    batch.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reads every line of `input` with a small limit, so the cases stay readable.
    async fn lines(input: &[u8], max: usize) -> Vec<TcpLine> {
        let mut reader = BufReader::with_capacity(4, input);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        loop {
            match read_line(&mut reader, &mut buf, max).await.unwrap() {
                TcpLine::End => return out,
                line => out.push(line),
            }
        }
    }

    fn msg(s: &str) -> TcpLine {
        TcpLine::Message(s.to_string())
    }

    // A line over the limit is dropped on its own: the lines either side of it,
    // and the connection, carry on. Reading in 4-byte chunks makes lines span
    // several reads.
    #[tokio::test]
    async fn drops_an_overlong_line_and_keeps_the_rest() {
        let input = b"first\n0123456789abcdef\nlast\n";
        assert_eq!(lines(input, 10).await, vec![msg("first"), TcpLine::TooLong, msg("last")]);
        // Exactly at the limit is still accepted.
        assert_eq!(lines(b"0123456789\n", 10).await, vec![msg("0123456789")]);
        // An overlong line the sender never finishes is still just dropped.
        assert_eq!(lines(b"ok\n0123456789abcdef", 10).await, vec![msg("ok"), TcpLine::TooLong]);
    }

    // Matches what tokio's lines() gave before: CRLF endings stripped, a final
    // line without a newline kept, empty lines kept. Invalid UTF-8 is replaced
    // instead of closing the connection.
    #[tokio::test]
    async fn reads_lines_like_before() {
        assert_eq!(lines(b"a\r\n\nb", 64).await, vec![msg("a"), msg(""), msg("b")]);
        assert_eq!(lines(b"caf\xff\n", 64).await, vec![msg("caf\u{fffd}")]);
        assert_eq!(lines(b"", 64).await, vec![]);
    }
}

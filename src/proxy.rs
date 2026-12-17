//! Hardened HTTP/1.1 reverse-proxy connector (std only).
//!
//! Request phases 1-2 run before anything reaches the upstream and response
//! phases 3-4 before anything reaches the client. Fail-closed everywhere:
//!
//! * framing is strict (RFC 9112): CL+TE, conflicting or overflowing
//!   Content-Length, Transfer-Encoding on HTTP/1.0, unknown or non-final
//!   transfer codings, malformed chunk sizes and a missing CRLF after chunk
//!   data are rejected, never "repaired"; the chunked decoder is incremental
//!   (no quadratic re-parsing) and bounds extensions and trailers;
//! * the request is forwarded exactly as inspected, re-framed with an explicit
//!   Content-Length; hop-by-hop headers (and custom fields named in
//!   `Connection`) are removed in both directions, but `Connection` naming
//!   an end-to-end field (Host, Content-Type, Authorization, Cookie, ...)
//!   is refused (400 / 502) instead of silently deleting what was inspected;
//!   absolute-form targets are reduced to origin-form after checking their
//!   authority against `Host`, authority-form is CONNECT-only, a
//!   well-formed exotic HTTP/x.y is judged by the rules as received and
//!   forwarded normalized to HTTP/1.1 (never verbatim), `Expect: 100-continue`
//!   is answered here and any other expectation gets 417;
//! * request bodies with a Content-Encoding (uninspectable) are refused (415)
//!   after the rules ran on them, unless explicitly allowed;
//! * request heads are read by a dedicated non-blocking reader thread
//!   outside the worker pool, so a distributed slowloris occupies
//!   bounded reader slots, never workers; bounded worker pool and queue
//!   (503 when saturated), per-client-IP connection cap (429), global
//!   memory budget for buffered bodies (503), total deadlines from
//!   accept for the request head and body (slowloris / slow POST),
//!   connect and read timeouts to the upstream, per-connection panic
//!   containment. The body stage still occupies a worker (bounded by
//!   the body deadline and the per-IP cap, and by the opt-in
//!   `body_min_rate` progress deadline when configured);
//! * responses: 1xx interim responses are skipped, HEAD/204/304 and 2xx to
//!   CONNECT carry no body (a Content-Length there must still be a single
//!   numeric value, else 502, and at most one is relayed), close-delimited
//!   and chunked bodies work; the response body has a total deadline from
//!   its head, so an upstream trickle cannot hold a worker forever; only the
//!   inspection window is buffered and the rest is streamed (ProcessPartial),
//!   so large downloads neither fail nor exhaust memory; a body cut short by
//!   the upstream is never presented as complete. Invalid upstream status
//!   lines or header fields become 502 (no response splitting).
//!
//! One request per connection (no keep-alive): no pipelining, no desync.
use crate::{Interruption, ReloadableWaf, Transaction, Waf};
use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSlice, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub listen: String,
    pub upstream: String,
    /// Maximum size of a request or response head.
    pub max_head: usize,
    /// Maximum number of field lines in a head (431 / 502 beyond).
    pub max_headers: usize,
    /// Maximum decoded request body (413 beyond).
    pub max_body: usize,
    /// Idle timeout for each client read/write.
    pub timeout: Duration,
    /// Total time allowed to receive the request head (slowloris).
    pub head_deadline: Duration,
    /// Total time allowed to receive the request body (slow POST).
    pub body_deadline: Duration,
    /// Minimum request-body progress rate in bytes/second; 0 disables.
    /// When set, a body that falls behind -- elapsed since the head
    /// completed exceeds `timeout` (initial grace) plus
    /// received/`body_min_rate` -- is cut with 408, freeing its worker
    /// long before `body_deadline`. A trickle that keeps resetting the
    /// idle timeout therefore cannot hold a worker for the whole body
    /// deadline. Opt-in: a legitimately slow uploader below the rate
    /// is cut too, so pick a rate under the slowest client served
    /// (Apache mod_reqtimeout's MinRate is the same idea).
    pub body_min_rate: usize,
    pub connect_timeout: Duration,
    /// Idle timeout for upstream reads (response head and body); also the
    /// total budget for the response body once its head is complete
    /// (a trickling upstream is cut at head_complete + upstream_timeout).
    pub upstream_timeout: Duration,
    /// Connections served concurrently.
    pub workers: usize,
    /// Accepted connections waiting for a worker; beyond it, immediate 503.
    pub queue: usize,
    /// Concurrent connections per client IP (served + queued); beyond, 429.
    pub max_conns_per_ip: usize,
    /// Global budget for buffered request bodies and response windows
    /// (WAF copies included); a request that would exceed it gets 503.
    pub max_buffered: usize,
    /// Refuse request bodies with a non-identity Content-Encoding (415).
    pub reject_encoded_bodies: bool,
    /// CORUS is the edge: replace X-Forwarded-For / X-Real-IP with the peer
    /// address seen by the proxy and drop every client-supplied identity
    /// header (Forwarded, X-Forwarded-*, True-Client-IP, X-Remote-User,
    /// X-Auth-Request-*, X-SSL-Client-*, Via, ...; all spoofable).
    /// Off = trusted chain, identity headers pass through. Method/URL
    /// override headers are stripped in both modes.
    pub forwarded_for: bool,
    /// Forward CONNECT tunnels to the upstream. Off by default: a WAF
    /// edge that forwards CONNECT is an open proxy to arbitrary
    /// authority-form targets, and the tunnel bytes after a 2xx are
    /// opaque to inspection. Opt in only when the upstream is a
    /// forward proxy by design.
    pub allow_connect: bool,
    /// Connections whose request head is still being read (outside the
    /// worker pool); beyond it, immediate 503. Slowloris heads live
    /// here, never in a worker.
    pub max_pending_heads: usize,
    /// Total bytes buffered for pending heads, counted as they grow (not
    /// only at admission); a head that would push the total past it gets
    /// 503, as do new connections while the cap is reached.
    pub max_pending_head_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            listen: "127.0.0.1:8080".into(),
            upstream: "127.0.0.1:80".into(),
            max_head: 64 * 1024,
            max_headers: 200,
            max_body: 13 * 1024 * 1024,
            timeout: Duration::from_secs(10),
            head_deadline: Duration::from_secs(15),
            body_deadline: Duration::from_secs(60),
            body_min_rate: 0,
            connect_timeout: Duration::from_secs(5),
            upstream_timeout: Duration::from_secs(60),
            workers: 512,
            queue: 2048,
            max_conns_per_ip: 64,
            max_buffered: 1 << 30,
            reject_encoded_bodies: true,
            forwarded_for: true,
            allow_connect: false,
            max_pending_heads: 8192,
            max_pending_head_bytes: 64 << 20,
        }
    }
}

/// Binds and serves forever on the calling thread.
pub fn serve(waf: Waf, cfg: ProxyConfig) -> io::Result<()> {
    serve_reloadable(Arc::new(ReloadableWaf::new(waf)), cfg)
}

/// Like [`serve`], with rules that can be hot-reloaded through `waf`
/// (each connection uses the rule set current when it was accepted).
pub fn serve_reloadable(waf: Arc<ReloadableWaf>, cfg: ProxyConfig) -> io::Result<()> {
    let listener = TcpListener::bind(&cfg.listen)?;
    run(listener, waf, Arc::new(cfg));
    Ok(())
}

/// Binds, serves on background threads and returns the bound address
/// (use port 0 in `cfg.listen` for an ephemeral port).
pub fn spawn(waf: Waf, cfg: ProxyConfig) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(&cfg.listen)?;
    let addr = listener.local_addr()?;
    let waf = Arc::new(ReloadableWaf::new(waf));
    std::thread::spawn(move || run(listener, waf, Arc::new(cfg)));
    Ok(addr)
}

/// Per-IP connection counts, sharded so the acceptor and connection
/// teardown do not serialize on one global lock.
const PER_IP_SHARDS: usize = 16;

fn per_ip_shard(ip: &IpAddr) -> usize {
    // Cheap address mix; shard choice needs spread, not secrecy (the
    // cap itself is enforced exactly inside the shard).
    let mut x: u64 = match ip {
        IpAddr::V4(a) => u32::from(*a) as u64,
        IpAddr::V6(a) => {
            let o = a.octets();
            u64::from_le_bytes(o[..8].try_into().unwrap()) ^ u64::from_le_bytes(o[8..].try_into().unwrap())
        }
    };
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    (x as usize) % PER_IP_SHARDS
}

/// State shared by the acceptor and the workers.
struct Shared {
    per_ip: [Mutex<HashMap<IpAddr, usize>>; PER_IP_SHARDS],
    buffered: AtomicUsize,
    cap: usize,
}

impl Shared {
    fn per_ip(&self, ip: &IpAddr) -> &Mutex<HashMap<IpAddr, usize>> {
        &self.per_ip[per_ip_shard(ip)]
    }
}

/// Holds one of the client IP's connection slots until the connection ends.
struct IpSlot {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.shared.per_ip(&self.ip).lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// Bytes of the global buffer budget held by one connection (1 MiB steps).
struct Reservation {
    shared: Arc<Shared>,
    held: usize,
}

impl Reservation {
    fn ensure(&mut self, need: usize) -> Result<(), Fail> {
        if need <= self.held {
            return Ok(());
        }
        let want = need.next_multiple_of(1 << 20);
        let add = want - self.held;
        let prev = self.shared.buffered.fetch_add(add, Ordering::AcqRel);
        if prev.saturating_add(add) > self.shared.cap {
            self.shared.buffered.fetch_sub(add, Ordering::AcqRel);
            return Err(Fail::Status(503));
        }
        self.held = want;
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.shared.buffered.fetch_sub(self.held, Ordering::AcqRel);
    }
}

struct Job {
    stream: TcpStream,
    accepted: Instant,
    /// When the head reader saw the complete head (body deadline anchor).
    head_complete: Instant,
    /// Bytes already read by the head reader (complete head + any
    /// body bytes that arrived with it).
    buf: Vec<u8>,
    _slot: IpSlot,
}

/// Bounded MPMC job queue. The lock is held only to push/pop; waiting
/// workers release it on the condvar, so dispatch never serializes
/// behind one worker blocked in `recv` holding a mutex (the std mpsc
/// receiver is not cloneable, which forced that shape before).
struct JobQueue {
    inner: Mutex<(VecDeque<Job>, bool, usize)>, // queue, closed, waiting workers
    ready: Condvar,
    cap: usize,
}

impl JobQueue {
    fn new(cap: usize) -> JobQueue {
        JobQueue {
            inner: Mutex::new((VecDeque::new(), false, 0)),
            ready: Condvar::new(),
            cap,
        }
    }
    /// `Err(job)` when full (or closed): caller answers 503, exactly
    /// the old bounded-channel saturation behavior.
    fn try_push(&self, job: Job) -> Result<(), Job> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // cap 0 was a rendezvous channel: a push succeeds only into a
        // waiting worker's hands, never into an unbounded buffer.
        if g.1 || (g.0.len() >= self.cap && !(self.cap == 0 && g.2 > g.0.len())) {
            return Err(job);
        }
        g.0.push_back(job);
        drop(g);
        self.ready.notify_one();
        Ok(())
    }
    /// Blocks until a job is available; `None` once closed and drained.
    fn pop(&self) -> Option<Job> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(job) = g.0.pop_front() {
                return Some(job);
            }
            if g.1 {
                return None;
            }
            g.2 += 1;
            g = self.ready.wait(g).unwrap_or_else(|e| e.into_inner());
            g.2 -= 1;
        }
    }
    fn close(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = true;
        drop(g);
        self.ready.notify_all();
    }
}

/// A connection still sending its request head, owned by the reader
/// thread. Workers only ever see complete heads.
struct Pending {
    stream: TcpStream,
    accepted: Instant,
    buf: Vec<u8>,
    scanned: usize,
    /// Consecutive polls that found no data, and when to poll again.
    idle: u32,
    next_poll: Instant,
    _slot: IpSlot,
}

fn run(listener: TcpListener, waf: Arc<ReloadableWaf>, cfg: Arc<ProxyConfig>) {
    let shared = Arc::new(Shared {
        per_ip: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        buffered: AtomicUsize::new(0),
        cap: cfg.max_buffered,
    });
    let jobs = Arc::new(JobQueue::new(cfg.queue));
    for _ in 0..cfg.workers.max(1) {
        let jobs = jobs.clone();
        let waf = waf.clone();
        let cfg = cfg.clone();
        let shared = shared.clone();
        // Bounded stacks: hundreds of workers must not reserve the
        // default 8 MiB each. Evaluation recursion is shallow (chains,
        // JSON depth is capped); 2 MiB is ample.
        let spawned = std::thread::Builder::new().stack_size(2 << 20).spawn(move || loop {
            let Some(job) = jobs.pop() else { return };
            // A bug in one connection must not shrink the pool.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle(
                    &waf.waf(),
                    job.stream,
                    job.buf,
                    job.accepted,
                    job.head_complete,
                    &cfg,
                    &shared,
                )
            }));
        });
        if spawned.is_err() {
            // Thread creation exhausted: serve with the workers we have
            // rather than dying and closing the listener.
            eprintln!("corus proxy: worker spawn failed, continuing with fewer workers");
            break;
        }
    }
    // Head reader: one thread, non-blocking sockets, owns every
    // connection until its request head is complete. A distributed
    // slowloris therefore occupies reader slots (bounded, cheap),
    // never workers.
    let (head_tx, head_rx) = sync_channel::<Pending>(cfg.max_pending_heads.max(1));
    {
        let cfg = cfg.clone();
        let jobs = jobs.clone();
        let spawned = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || head_reader(head_rx, jobs, cfg));
        if spawned.is_err() {
            // Without the reader no head is ever read: refuse to serve
            // rather than accept connections that would only time out.
            eprintln!("corus proxy: cannot start the head reader thread");
            return;
        }
    }
    let reject = |mut s: TcpStream, st: u16| {
        let _ = s.set_nonblocking(false);
        let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = s.write_all(&simple_response(st, ""));
    };
    loop {
        let (s, peer) = match listener.accept() {
            Ok(x) => x,
            // EMFILE and friends: back off instead of spinning.
            Err(_) => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let _ = s.set_nodelay(true);
        let ip = peer.ip();
        {
            let mut m = shared.per_ip(&ip).lock().unwrap_or_else(|e| e.into_inner());
            let n = m.entry(ip).or_insert(0);
            if *n >= cfg.max_conns_per_ip.max(1) {
                drop(m);
                reject(s, 429);
                continue;
            }
            *n += 1;
        }
        let accepted = Instant::now();
        let pending = Pending {
            stream: s,
            accepted,
            buf: Vec::new(),
            scanned: 0,
            idle: 0,
            next_poll: accepted,
            _slot: IpSlot {
                shared: shared.clone(),
                ip,
            },
        };
        match head_tx.try_send(pending) {
            Ok(()) => {}
            Err(TrySendError::Full(p)) => reject(p.stream, 503),
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
}

/// Consecutive empty polls before a pending head starts backing off.
const HEAD_FREE_POLLS: u32 = 8;
/// Longest pause between two polls of an idle pending head.
const HEAD_MAX_BACKOFF_MS: u64 = 64;

/// Pause before the next poll of a head that was idle `idle` times in a
/// row: none for the first polls (a legitimate head arrives at once),
/// then 1, 1, 2, 2, 4 ... up to 64 ms. Any byte resets it.
fn head_backoff(idle: u32) -> Duration {
    if idle < HEAD_FREE_POLLS {
        return Duration::ZERO;
    }
    let exp = ((idle - HEAD_FREE_POLLS) / 2).min(6);
    Duration::from_millis((1u64 << exp).min(HEAD_MAX_BACKOFF_MS))
}

/// Reads request heads outside the worker pool, recovering from a panic
/// instead of taking every future connection down with the reader.
fn head_reader(intake: std::sync::mpsc::Receiver<Pending>, workers: Arc<JobQueue>, cfg: Arc<ProxyConfig>) {
    let mut pending: Vec<Pending> = Vec::new();
    let mut pending_bytes = 0usize;
    loop {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            head_loop(&intake, &workers, &cfg, &mut pending, &mut pending_bytes)
        }));
        if r.is_ok() {
            workers.close();
            return; // listener or workers gone: shutting down
        }
        eprintln!(
            "corus proxy: head reader recovered from a panic, {} pending heads dropped",
            pending.len()
        );
        pending.clear();
        pending_bytes = 0;
    }
}

/// One sweep at most per millisecond; each due connection is drained
/// until WouldBlock (bounded per connection per sweep for fairness), so
/// a head already in the kernel is dispatched in one sweep. Idle
/// connections back off up to 64 ms between polls, so thousands of
/// slowloris heads cost a few dozen syscalls per millisecond instead of
/// one per connection. Complete heads, oversized heads and EOFs with
/// data are dispatched to the workers with their buffered bytes;
/// expired partial heads get 408 here (the deadline is also checked
/// after every read, so a continuously-ready or trickling head cannot
/// outlive it), expired or closed empty ones are dropped silently
/// (scanners), exactly as the worker path behaved. Buffered
/// pending-head bytes are accounted as they grow: a head that would
/// push the total past `max_pending_head_bytes` gets 503 instead of
/// growing unchecked.
fn head_loop(
    intake: &std::sync::mpsc::Receiver<Pending>,
    workers: &JobQueue,
    cfg: &ProxyConfig,
    pending: &mut Vec<Pending>,
    pending_bytes: &mut usize,
) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut chunk = [0u8; 16 * 1024];
    let mut next_sweep = Instant::now();
    loop {
        // Wait for new connections until the next sweep is due (a new
        // connection wakes the reader at once; idle, it blocks 50 ms).
        let now = Instant::now();
        let wait = if pending.is_empty() {
            Duration::from_millis(50)
        } else {
            next_sweep.saturating_duration_since(now)
        };
        let first = match intake.recv_timeout(wait) {
            Ok(p) => Some(p),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Bounded drain: an accept flood cannot starve the sweep.
        for p in first
            .into_iter()
            .chain(std::iter::from_fn(|| intake.try_recv().ok()))
            .take(1024)
        {
            if pending.len() >= cfg.max_pending_heads.max(1) || *pending_bytes >= cfg.max_pending_head_bytes {
                reject_conn(p.stream, 503);
            } else {
                let _ = p.stream.set_nonblocking(true);
                pending.push(p);
            }
        }
        let now = Instant::now();
        if now < next_sweep {
            continue;
        }
        next_sweep = now + Duration::from_millis(1);
        let mut i = 0;
        while i < pending.len() {
            let expired = pending[i].accepted + cfg.head_deadline <= now;
            if !expired && pending[i].next_poll > now {
                i += 1;
                continue;
            }
            // 0 = keep, 1 = dispatch, 2 = drop, otherwise reject status
            let mut action = 0u16;
            let mut budget = 256 * 1024usize;
            loop {
                // Read at most one byte past the remaining allowance, so
                // growth past the cap is detected, never buffered whole.
                let allowance = cfg.max_pending_head_bytes.saturating_sub(*pending_bytes);
                let want = chunk.len().min(allowance.saturating_add(1)).min(budget.max(1));
                match pending[i].stream.read(&mut chunk[..want]) {
                    Ok(0) => {
                        // EOF: with data the worker answers 400; empty is
                        // a scanner, dropped without occupying a worker.
                        action = if pending[i].buf.is_empty() { 2 } else { 1 };
                        break;
                    }
                    Ok(n) => {
                        budget = budget.saturating_sub(n);
                        let p = &mut pending[i];
                        p.idle = 0;
                        p.next_poll = now;
                        let spare = p.buf.capacity() - p.buf.len();
                        if spare < n {
                            p.buf.reserve_exact(n - spare);
                        }
                        p.buf.extend_from_slice(&chunk[..n]);
                        *pending_bytes += n;
                        if *pending_bytes > cfg.max_pending_head_bytes {
                            action = 503;
                            break;
                        }
                        let from = p.scanned.saturating_sub(3);
                        // Bare LF/CR also dispatches: the worker rejects
                        // it with 400 at once instead of the head deadline
                        // answering a misleading 408.
                        let complete = find_head_end(&p.buf, from).is_some()
                            || bare_line_ending_from(&p.buf, p.scanned.saturating_sub(1));
                        p.scanned = p.buf.len();
                        if complete || p.buf.len() > cfg.max_head {
                            action = 1;
                            break;
                        }
                        if p.accepted + cfg.head_deadline <= Instant::now() {
                            // Checked after every read, not only on
                            // WouldBlock: a head that keeps the socket
                            // ready cannot outlive its deadline.
                            action = 408;
                            break;
                        }
                        if budget == 0 {
                            break; // fairness: next sweep continues here
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if expired {
                            action = if pending[i].buf.is_empty() { 2 } else { 408 };
                        } else {
                            let p = &mut pending[i];
                            p.idle = p.idle.saturating_add(1);
                            p.next_poll = now + head_backoff(p.idle);
                        }
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        action = 2;
                        break;
                    }
                }
            }
            if action == 0 {
                i += 1;
                continue;
            }
            let p = pending.swap_remove(i);
            *pending_bytes -= p.buf.len();
            match action {
                1 => {
                    let _ = p.stream.set_nonblocking(false);
                    let job = Job {
                        stream: p.stream,
                        accepted: p.accepted,
                        head_complete: Instant::now(),
                        buf: p.buf,
                        _slot: p._slot,
                    };
                    match workers.try_push(job) {
                        Ok(()) => {}
                        Err(job) => reject_conn(job.stream, 503),
                    }
                }
                2 => {}
                st => reject_conn(p.stream, st),
            }
        }
    }
}

fn reject_conn(mut s: TcpStream, st: u16) {
    let _ = s.set_nonblocking(false);
    let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = s.write_all(&simple_response(st, ""));
}

// ------------------------------------------------------------------ errors

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    /// Answer with this status and close.
    Status(u16),
    /// Close silently (peer went away, or nothing sensible can be sent).
    Close,
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Blocked",
    }
}

/// IMF-fixdate for the `Date` header (RFC 9110 5.6.7 / 6.6.1: a server
/// generating a response sends Date unless it has no clock).
fn http_date() -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, mo, d, h, mi, sec, wd) = crate::transaction::civil(now);
    format!(
        "{}, {d:02} {} {y} {h:02}:{mi:02}:{sec:02} GMT",
        DAYS[(wd % 7) as usize],
        MONTHS[(mo.clamp(1, 12) - 1) as usize]
    )
}

fn simple_response(status: u16, extra: &str) -> Vec<u8> {
    // 429/503 carry Retry-After (RFC 9110 10.2.3): the saturation and
    // per-IP caps are transient, and clients should not retry instantly.
    let retry = if matches!(status, 429 | 503) {
        "Retry-After: 1\r\n"
    } else {
        ""
    };
    format!(
        "HTTP/1.1 {status} {}\r\nDate: {}\r\nContent-Length: 0\r\n{retry}{extra}Connection: close\r\n\r\n",
        reason(status),
        http_date()
    )
    .into_bytes()
}

// ------------------------------------------------------------------ connection

struct Conn {
    s: TcpStream,
    buf: Vec<u8>,
    idle: Duration,
}

impl Conn {
    /// Reads more bytes into `buf`; Ok(0) is EOF. Times out at the idle
    /// timeout or the deadline, whichever comes first.
    fn fill(&mut self, deadline: Instant) -> Result<usize, Fail> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Fail::Status(408));
            }
            let _ = self
                .s
                .set_read_timeout(Some(left.min(self.idle).max(Duration::from_millis(1))));
            match self.s.read(&mut chunk) {
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    return Err(Fail::Status(408))
                }
                Err(_) => return Err(Fail::Close),
            }
        }
    }

    fn send(&mut self, data: &[u8]) -> Result<(), Fail> {
        self.send_parts(&[data])
    }

    /// One vectored write for head+body / chunk framing pieces, so small
    /// messages leave as a single segment instead of Nagle-delayed pieces.
    fn send_parts(&mut self, parts: &[&[u8]]) -> Result<(), Fail> {
        let _ = self.s.set_write_timeout(Some(self.idle));
        let (mut idx, mut off) = (0usize, 0usize);
        while idx < parts.len() {
            if off >= parts[idx].len() {
                idx += 1;
                off = 0;
                continue;
            }
            let mut slices = [IoSlice::new(&[]); 8];
            let mut n = 0;
            for part in &parts[idx..] {
                if n == slices.len() {
                    break;
                }
                let from = if n == 0 { off } else { 0 };
                if from < part.len() {
                    slices[n] = IoSlice::new(&part[from..]);
                    n += 1;
                }
            }
            match self.s.write_vectored(&slices[..n]) {
                Ok(0) => return Err(Fail::Close),
                Ok(mut wrote) => {
                    while wrote > 0 {
                        let avail = parts[idx].len() - off;
                        if wrote < avail {
                            off += wrote;
                            wrote = 0;
                        } else {
                            wrote -= avail;
                            idx += 1;
                            off = 0;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(Fail::Close),
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ heads

struct Head {
    first_line: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
}

fn trim_ows(v: &[u8]) -> &[u8] {
    let st = v.iter().position(|c| !matches!(c, b' ' | b'\t')).unwrap_or(v.len());
    let en = v.iter().rposition(|c| !matches!(c, b' ' | b'\t')).map_or(st, |p| p + 1);
    &v[st..en.max(st)]
}

/// Earliest head terminator in `buf[from..]`: CRLFCRLF, or the bare-LF
/// forms (\n\n, \r\n\n, \n\r\n) some clients/upstreams emit. The bare
/// forms only end the wait: `read_head` rejects any head containing a
/// bare LF/CR with 400 (see `bare_line_ending`), so recognising them
/// here answers promptly instead of holding the connection to its head
/// deadline. Returns (raw_end, total_end).
fn find_head_end(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        match buf[i] {
            b'\r' if buf[i..].starts_with(b"\r\n\r\n") => return Some((i, i + 4)),
            b'\r' if buf[i..].starts_with(b"\r\n\n") => return Some((i, i + 3)),
            b'\n' if buf[i..].starts_with(b"\n\r\n") => return Some((i, i + 3)),
            b'\n' if buf[i..].starts_with(b"\n\n") => return Some((i, i + 2)),
            _ => i += 1,
        }
    }
    None
}

/// True if `buf[..]` contains a bare LF or a bare CR. RFC 9112 2.2 lets
/// a recipient recognize bare LF as a line terminator (a MAY), but CORUS
/// rejects it: accepting it is a classic parser-disagreement surface,
/// and the head is re-serialized anyway, so no legitimate client needs
/// it. A bare CR must be rejected or replaced (MUST); CORUS rejects. A
/// trailing CR is undecided (its LF may be in flight).
fn bare_line_ending(buf: &[u8]) -> bool {
    bare_line_ending_from(buf, 0)
}

/// As above, scanning only from `start` (the caller keeps a watermark so
/// a trickling head is never rescanned whole: no quadratic slowloris).
fn bare_line_ending_from(buf: &[u8], start: usize) -> bool {
    buf.iter().enumerate().skip(start).any(|(i, &b)| match b {
        b'\n' => i == 0 || buf[i - 1] != b'\r',
        b'\r' => i + 1 < buf.len() && buf[i + 1] != b'\n',
        _ => false,
    })
}

/// Reads one head (start line + field lines), leaving any following
/// bytes in `buf`. `too_big` is the status for oversized heads.
fn read_head(c: &mut Conn, max: usize, max_lines: usize, deadline: Instant, too_big: u16) -> Result<Head, Fail> {
    let mut scanned = 0usize;
    loop {
        let from = scanned.saturating_sub(3);
        if let Some((raw_end, end)) = find_head_end(&c.buf, from) {
            if end > max {
                // a complete head already buffered whole is still oversized
                return Err(Fail::Status(too_big));
            }
            if bare_line_ending(&c.buf[..end]) {
                return Err(Fail::Status(400));
            }
            let raw: Vec<u8> = c.buf.drain(..end).collect();
            return parse_head(&raw[..raw_end], max_lines, too_big);
        }
        if bare_line_ending_from(&c.buf, scanned.saturating_sub(1)) {
            // Reject now instead of holding the connection to the head
            // deadline and answering a misleading 408.
            return Err(Fail::Status(400));
        }
        scanned = c.buf.len();
        if c.buf.len() > max {
            return Err(Fail::Status(too_big));
        }
        match c.fill(deadline) {
            Ok(0) => {
                return Err(if c.buf.is_empty() {
                    Fail::Close
                } else {
                    Fail::Status(400)
                })
            }
            Ok(_) => {}
            // nothing received at all: close quietly (scanners, idle keep-alives)
            Err(Fail::Status(408)) if c.buf.is_empty() => return Err(Fail::Close),
            Err(f) => return Err(f),
        }
    }
}

/// Field lines end in CRLF; bare LF/CR were already rejected by
/// `read_head`. Values are OWS-trimmed (RFC 9112 5.1), as Apache/nginx
/// present them to the WAF. One empty line before the start-line is
/// ignored (RFC 9112 2.2: a server SHOULD ignore at least one); a second
/// one ends the head early and the empty start-line is a 400.
fn parse_head(raw: &[u8], max_lines: usize, too_big: u16) -> Result<Head, Fail> {
    let mut lines = raw.split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut first = lines.next().ok_or(Fail::Status(400))?;
    if first.is_empty() {
        first = lines.next().ok_or(Fail::Status(400))?;
    }
    let first = first.to_vec();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= max_lines {
            return Err(Fail::Status(too_big));
        }
        // obs-fold (leading whitespace) is caught by the token check later
        let colon = line.iter().position(|b| *b == b':').ok_or(Fail::Status(400))?;
        headers.push((line[..colon].to_vec(), trim_ows(&line[colon + 1..]).to_vec()));
    }
    Ok(Head {
        first_line: first,
        headers,
    })
}

fn values<'a>(h: &'a Head, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    h.headers
        .iter()
        .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

fn list_tokens<'a>(h: &'a Head, name: &'a [u8]) -> impl Iterator<Item = Vec<u8>> + 'a {
    values(h, name)
        .flat_map(|v| v.split(|b| *b == b','))
        .map(|t| trim_ows(t).to_ascii_lowercase())
        .filter(|t| !t.is_empty())
}

fn ctl_in_value(v: &[u8]) -> bool {
    v.iter().any(|c| (*c < 0x20 && *c != b'\t') || *c == 0x7f)
}

/// A well-formed `HTTP/x.y` this connector does not speak (1.2+, 2.0,
/// 9.9). It passes transport so CRS policy (920430) judges the version
/// as received, but is forwarded normalized to HTTP/1.1, never verbatim:
/// the backend must not interpret framing under a version the WAF did
/// not. Malformed versions and HTTP/0.x stay plain 400.
fn unsupported_version(v: &[u8]) -> bool {
    v.len() == 8
        && &v[..5] == b"HTTP/"
        && v[5].is_ascii_digit()
        && v[5] != b'0'
        && v[6] == b'.'
        && v[7].is_ascii_digit()
        && v != b"HTTP/1.0"
        && v != b"HTTP/1.1"
}

/// CONNECT target: authority-form `host:port` only, with a real port.
fn valid_authority(target: &[u8]) -> bool {
    let Some(i) = target.iter().rposition(|c| *c == b':') else {
        return false;
    };
    let (host, port) = (&target[..i], &target[i + 1..]);
    if host.is_empty()
        || port.is_empty()
        || port.len() > 5
        || !port.iter().all(|c| c.is_ascii_digit())
        || std::str::from_utf8(port)
            .ok()
            .and_then(|p| p.parse::<u32>().ok())
            .map_or(true, |p| p == 0 || p > 65535)
    {
        return false;
    }
    if host.starts_with(b"[") {
        // IPv6 literal: hex, colons, dots (v4 tail), closing bracket
        return host.ends_with(b"]")
            && host.len() > 2
            && host[1..host.len() - 1]
                .iter()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, b':' | b'.'));
    }
    host.iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
}

/// RFC 9112 strict transport validation, before SecLang phase 1: invalid
/// request line, control characters in header names/values, invalid
/// Content-Length framing, missing/empty/invalid Host on HTTP/1.1, CONNECT
/// without authority port, fragment in request-target. Only HTTP/1.0 and
/// HTTP/1.1 are spoken; authority-form is CONNECT-only and other schemes
/// or bare targets are not origin-form the upstream could re-interpret.
fn valid_request_head(parts: &[&[u8]], head: &Head) -> bool {
    if !crate::body::is_token(parts[0]) {
        return false;
    }
    // Well-formed HTTP/x.y (major >= 1) passes transport; CRS judges it.
    let v = parts[2];
    if !(v.len() == 8
        && &v[..5] == b"HTTP/"
        && v[5].is_ascii_digit()
        && v[5] != b'0'
        && v[6] == b'.'
        && v[7].is_ascii_digit())
    {
        return false;
    }
    let target = parts[1];
    if target.is_empty() || target.iter().any(|c| *c <= 0x20 || *c == 0x7f) || target.contains(&b'#') {
        return false;
    }
    // Raw backslash in the path: browsers and Windows/servlet backends
    // fold it to '/', so /a\..\admin routes as /admin while path rules
    // inspected a different string. Reject, never normalize-and-forward.
    let path_part = target.split(|c| *c == b'?').next().unwrap_or(target);
    if path_part.contains(&b'\\') {
        return false;
    }
    if parts[0].eq_ignore_ascii_case(b"CONNECT") {
        if !valid_authority(target) {
            return false;
        }
    } else {
        let lower: Vec<u8> = target.iter().take(8).map(|c| c.to_ascii_lowercase()).collect();
        let absolute = lower.starts_with(b"http://") || lower.starts_with(b"https://");
        if !(target == b"*" || target.starts_with(b"/") || absolute) {
            return false;
        }
    }
    let mut hosts = 0;
    for (k, v) in &head.headers {
        if !crate::body::is_token(k) || ctl_in_value(v) {
            return false;
        }
        if k.eq_ignore_ascii_case(b"host") {
            hosts += 1;
            // Empty Host is an HTTP/1.0 allowance only; otherwise the
            // value must be a well-formed authority (RFC 9110 7.2):
            // reg-name or [IPv6], optional :port in 1..=65535. A bogus
            // port or bracket is routed differently by different
            // backends, so it never reaches one.
            if v.is_empty() {
                if parts[2] != b"HTTP/1.0" {
                    return false;
                }
            } else if !valid_host_authority(v) {
                return false;
            }
        }
    }
    // Duplicate Host is ambiguous on every version (backends pick first,
    // last, or reject): HTTP/1.0 may omit Host, never repeat it.
    hosts <= 1 && (parts[2] == b"HTTP/1.0" || hosts == 1)
}

/// `Host` value: reg-name (unreserved / sub-delims / pct-encoded, plus
/// the underscore real deployments use) or an `[IPv6]` literal, with an
/// optional port. Zone ids (`%25eth0`) are rejected: backends disagree.
fn valid_host_authority(v: &[u8]) -> bool {
    let (host, port) = if v.starts_with(b"[") {
        let Some(close) = v.iter().position(|c| *c == b']') else {
            return false;
        };
        let inside = &v[1..close];
        if inside.is_empty()
            || !inside.iter().all(|c| c.is_ascii_hexdigit() || matches!(c, b':' | b'.'))
            || !inside.contains(&b':')
        {
            return false;
        }
        match &v[close + 1..] {
            [] => (&v[..close + 1], None),
            [b':', rest @ ..] => (&v[..close + 1], Some(rest)),
            _ => return false,
        }
    } else {
        match v.iter().position(|c| *c == b':') {
            Some(i) => (&v[..i], Some(&v[i + 1..])),
            None => (v, None),
        }
    };
    if !v.starts_with(b"[")
        && (host.is_empty()
            || host.starts_with(b".")
            || host.ends_with(b"-")
            || !host.iter().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        b'-' | b'.'
                            | b'_'
                            | b'~'
                            | b'!'
                            | b'$'
                            | b'&'
                            | b'\''
                            | b'('
                            | b')'
                            | b'*'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                    )
            }))
    {
        return false;
    }
    match port {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.len() <= 5
                && p.iter().all(|c| c.is_ascii_digit())
                && std::str::from_utf8(p)
                    .ok()
                    .and_then(|x| x.parse::<u32>().ok())
                    .is_some_and(|n| (1..=65535).contains(&n))
        }
    }
}

/// Absolute-form `http(s)://authority/path` -> origin-form, after checking
/// that the authority is the Host the WAF inspected (an origin server must
/// prefer the target's authority, RFC 9112 3.2.2). Other forms unchanged.
fn origin_form(target: &[u8], head: &Head) -> Result<Option<Vec<u8>>, Fail> {
    let lower = target
        .iter()
        .take(8)
        .map(|c| c.to_ascii_lowercase())
        .collect::<Vec<u8>>();
    let skip = if lower.starts_with(b"http://") {
        7
    } else if lower.starts_with(b"https://") {
        8
    } else {
        return Ok(None);
    };
    let rest = &target[skip..];
    let end = rest.iter().position(|c| matches!(c, b'/' | b'?')).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = values(head, b"host").next().unwrap_or(b"");
    // The scheme's default port is the same authority with or without it
    // (RFC 9110 7.2): http://a:80/ with Host: a is one authority, not a
    // mismatch. Any other port must match Host exactly.
    let default_port: &[u8] = if skip == 7 { b":80" } else { b":443" };
    let authority_bare = authority
        .len()
        .checked_sub(default_port.len())
        .filter(|&n| authority[n..].eq_ignore_ascii_case(default_port))
        .map_or(authority, |n| &authority[..n]);
    if authority.is_empty()
        || authority.contains(&b'@')
        || !(authority.eq_ignore_ascii_case(host) || authority_bare.eq_ignore_ascii_case(host))
    {
        return Err(Fail::Status(400));
    }
    let mut path = rest[end..].to_vec();
    if !path.starts_with(b"/") {
        path.insert(0, b'/');
    }
    Ok(Some(path))
}

// ------------------------------------------------------------------ framing

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Response delimited by connection close.
    Close,
}

fn parse_length(head: &Head, bad: Fail) -> Result<Option<u64>, Fail> {
    // Deliberately stricter than RFC 9112 6.3's MAY-deduplicate: repeated
    // fields must be byte-identical, and the list form ("3, 3") is
    // rejected. Apache/nginx/Go each reject some of these shapes, so
    // accepting them would create exactly the parser disagreement a WAF
    // exists to remove. Conflicting or overflowing values are errors,
    // never "0": that would desynchronize the framing.
    let cls: Vec<&[u8]> = values(head, b"content-length").collect();
    let Some(first) = cls.first() else { return Ok(None) };
    for cl in &cls {
        if cl.is_empty() || !cl.iter().all(|c| c.is_ascii_digit()) || cl != first {
            return Err(bad);
        }
    }
    std::str::from_utf8(first)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Some)
        .ok_or(bad)
}

fn request_framing(head: &Head, version: &[u8], max_body: usize) -> Result<Framing, Fail> {
    if values(head, b"transfer-encoding").next().is_some() {
        let te: Vec<Vec<u8>> = list_tokens(head, b"transfer-encoding").collect();
        if values(head, b"content-length").next().is_some() {
            return Err(Fail::Status(400)); // CL + TE (RFC 9112 6.3): smuggling vector
        }
        if version == b"HTTP/1.0" || te.last().map(|t| t.as_slice()) != Some(b"chunked") {
            return Err(Fail::Status(400)); // faulty framing / length undeterminable
        }
        if te.len() != 1 {
            // gzip/deflate or repeated chunked: bytes the WAF never saw decoded
            return Err(Fail::Status(501));
        }
        return Ok(Framing::Chunked);
    }
    match parse_length(head, Fail::Status(400))? {
        Some(n) if n > max_body as u64 => Err(Fail::Status(413)),
        Some(0) | None => Ok(Framing::None),
        Some(n) => Ok(Framing::Length(n)),
    }
}

fn response_framing(head: &Head, method: &[u8], status: u16) -> Result<Framing, Fail> {
    let connect_ok = method.eq_ignore_ascii_case(b"CONNECT") && (200..300).contains(&status);
    if method.eq_ignore_ascii_case(b"HEAD") || connect_ok || status < 200 || status == 204 || status == 304 {
        // No body is carried, but a Content-Length here is relayed to the
        // client as representation metadata (HEAD/304): it must be a
        // single numeric value, never duplicated or invalid (502).
        if values(head, b"content-length").count() > 1 {
            return Err(Fail::Status(502));
        }
        parse_length(head, Fail::Status(502))?;
        return Ok(Framing::None);
    }
    if values(head, b"transfer-encoding").next().is_some() {
        let te: Vec<Vec<u8>> = list_tokens(head, b"transfer-encoding").collect();
        if te.len() == 1 && te[0] == b"chunked" {
            return Ok(Framing::Chunked);
        }
        return Err(Fail::Status(502));
    }
    match parse_length(head, Fail::Status(502))? {
        Some(n) => Ok(Framing::Length(n)),
        None => Ok(Framing::Close),
    }
}

// ------------------------------------------------------------------ chunked

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CState {
    Size,
    Data(u64),
    DataCr,
    DataLf,
    Trailer,
    Done,
}

/// Strict, incremental `chunked` decoder (RFC 9112 7.1).
struct Chunked {
    state: CState,
    line: Vec<u8>,
    trailer_bytes: usize,
}

const MAX_CHUNK_LINE: usize = 4096;
const MAX_TRAILERS: usize = 16 * 1024;

impl Chunked {
    fn new() -> Chunked {
        Chunked {
            state: CState::Size,
            line: Vec::new(),
            trailer_bytes: 0,
        }
    }

    /// `1*HEXDIG [ BWS ";" ext ]`; anything else (sign, `0x`, leading
    /// space, junk, more than 16 digits) is rejected.
    fn parse_size(line: &[u8]) -> Option<u64> {
        let hex_end = line.iter().position(|c| !c.is_ascii_hexdigit()).unwrap_or(line.len());
        if hex_end == 0 || hex_end > 16 || ctl_in_value(line) {
            return None;
        }
        let rest = trim_ows(&line[hex_end..]);
        if !rest.is_empty() && rest[0] != b';' {
            return None;
        }
        u64::from_str_radix(std::str::from_utf8(&line[..hex_end]).ok()?, 16).ok()
    }

    /// Consumes bytes from `input`, appending at most `room` decoded bytes
    /// to `out`. Returns how many input bytes were consumed.
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>, mut room: usize) -> Result<usize, Fail> {
        let bad = Fail::Status(400);
        let mut i = 0;
        while i < input.len() {
            match self.state {
                CState::Size | CState::Trailer => {
                    let b = input[i];
                    i += 1;
                    if b != b'\n' {
                        self.line.push(b);
                        if self.line.len() > MAX_CHUNK_LINE {
                            return Err(bad);
                        }
                        continue;
                    }
                    let line = std::mem::take(&mut self.line);
                    let line = line.strip_suffix(b"\r").ok_or(bad)?; // bare LF
                    if self.state == CState::Size {
                        let n = Chunked::parse_size(line).ok_or(bad)?;
                        self.state = if n == 0 { CState::Trailer } else { CState::Data(n) };
                    } else if line.is_empty() {
                        self.state = CState::Done;
                        return Ok(i);
                    } else {
                        self.trailer_bytes += line.len();
                        let colon = line.iter().position(|c| *c == b':').ok_or(bad)?;
                        if self.trailer_bytes > MAX_TRAILERS
                            || !crate::body::is_token(&line[..colon])
                            || ctl_in_value(&line[colon + 1..])
                        {
                            return Err(bad);
                        }
                    }
                }
                CState::Data(n) => {
                    if room == 0 {
                        return Ok(i);
                    }
                    let take = (input.len() - i).min(n.min(usize::MAX as u64) as usize).min(room);
                    out.extend_from_slice(&input[i..i + take]);
                    i += take;
                    room -= take;
                    let left = n - take as u64;
                    self.state = if left == 0 { CState::DataCr } else { CState::Data(left) };
                }
                // chunk data MUST be followed by CRLF (classic smuggling gap)
                CState::DataCr => {
                    if input[i] != b'\r' {
                        return Err(bad);
                    }
                    i += 1;
                    self.state = CState::DataLf;
                }
                CState::DataLf => {
                    if input[i] != b'\n' {
                        return Err(bad);
                    }
                    i += 1;
                    self.state = CState::Size;
                }
                CState::Done => return Ok(i),
            }
        }
        Ok(i)
    }
}

// ------------------------------------------------------------------ bodies

struct BodyReader {
    framing: Framing,
    remaining: u64,
    chunked: Chunked,
    finished: bool,
    /// Raw framing bytes consumed (bounds chunked overhead).
    raw: usize,
}

impl BodyReader {
    fn new(framing: Framing) -> BodyReader {
        BodyReader {
            framing,
            remaining: if let Framing::Length(n) = framing { n } else { 0 },
            chunked: Chunked::new(),
            finished: matches!(framing, Framing::None | Framing::Length(0)),
            raw: 0,
        }
    }

    /// Appends up to `room` (>= 1) decoded bytes to `out`. Returns false once
    /// the body is complete; a premature EOF is an error (400).
    fn read(&mut self, c: &mut Conn, deadline: Instant, out: &mut Vec<u8>, room: usize) -> Result<bool, Fail> {
        if self.finished {
            return Ok(false);
        }
        if c.buf.is_empty() && c.fill(deadline)? == 0 {
            if self.framing == Framing::Close {
                self.finished = true;
                return Ok(false);
            }
            return Err(Fail::Status(400));
        }
        match self.framing {
            Framing::None => self.finished = true,
            Framing::Length(_) => {
                let take = c
                    .buf
                    .len()
                    .min(self.remaining.min(usize::MAX as u64) as usize)
                    .min(room);
                out.extend(c.buf.drain(..take));
                self.remaining -= take as u64;
                self.finished = self.remaining == 0;
            }
            Framing::Close => {
                let take = c.buf.len().min(room);
                out.extend(c.buf.drain(..take));
            }
            Framing::Chunked => {
                let used = self.chunked.feed(&c.buf, out, room)?;
                c.buf.drain(..used);
                self.raw += used;
                self.finished = self.chunked.state == CState::Done;
            }
        }
        Ok(!self.finished)
    }
}

/// Reads a whole request body: bounded size, bounded chunked overhead,
/// total deadline, and -- when `min_rate > 0` -- a progress deadline:
/// by `start + grace + received/min_rate` the body must have grown
/// past `received`, or the read is cut with 408. The progress deadline
/// only ever tightens the total deadline, never extends it.
#[allow(clippy::too_many_arguments)]
fn read_request_body(
    c: &mut Conn,
    framing: Framing,
    max: usize,
    deadline: Instant,
    start: Instant,
    grace: Duration,
    min_rate: usize,
    mem: &mut Reservation,
) -> Result<Vec<u8>, Fail> {
    let mut r = BodyReader::new(framing);
    let mut body = Vec::new();
    if let Framing::Length(n) = framing {
        body.reserve_exact(n as usize); // n <= max: no doubling, no 2x peak
    }
    let overhead = max.saturating_mul(2).saturating_add(64 * 1024);
    loop {
        let room = max + 1 - body.len().min(max);
        let effective = if min_rate > 0 {
            let earned = Duration::from_micros((body.len() as u64).saturating_mul(1_000_000) / min_rate as u64);
            deadline.min(start + grace + earned)
        } else {
            deadline
        };
        if !r.read(c, effective, &mut body, room)? {
            break;
        }
        if body.len() > max || r.raw > overhead {
            return Err(Fail::Status(413));
        }
        mem.ensure(body.capacity())?; // 1x: the WAF takes this buffer by value
    }
    if body.len() > max {
        return Err(Fail::Status(413));
    }
    Ok(body)
}

// ------------------------------------------------------------------ forwarding

const HOP_BY_HOP: &[&[u8]] = &[
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
    b"content-length",
    b"proxy-authorization",
    b"proxy-authenticate",
];

/// End-to-end fields a `Connection` header must not name: naming one
/// would delete, after inspection, exactly what the WAF decided on
/// (Host routing, Content-Type body parsing, credentials, cookies,
/// cache/security policy, client identity). Refused, not stripped.
const PROTECTED: &[&[u8]] = &[
    b"host",
    b"content-type",
    b"content-encoding",
    b"content-language",
    b"content-location",
    b"content-disposition",
    b"content-range",
    b"authorization",
    b"cookie",
    b"set-cookie",
    b"www-authenticate",
    b"location",
    b"cache-control",
    b"pragma",
    b"expires",
    b"etag",
    b"last-modified",
    b"date",
    b"age",
    b"vary",
    b"allow",
    b"accept",
    b"accept-charset",
    b"accept-encoding",
    b"accept-language",
    b"user-agent",
    b"referer",
    b"origin",
    b"range",
    b"if-match",
    b"if-none-match",
    b"if-modified-since",
    b"if-unmodified-since",
    b"if-range",
    b"expect",
    b"forwarded",
    b"x-real-ip",
    b"x-http-method-override",
    b"x-method-override",
    b"x-original-method",
    b"x-original-url",
    b"x-rewrite-url",
    b"true-client-ip",
    b"cf-connecting-ip",
    b"x-client-ip",
    b"x-original-ip",
    b"x-cluster-client-ip",
    b"fastly-client-ip",
    b"client-ip",
    b"x-remote-ip",
    b"x-remote-addr",
    b"x-proxyuser-ip",
    b"incap-client-ip",
    b"x-sucuri-clientip",
    b"x-azure-clientip",
    b"x-remote-user",
    b"remote-user",
    b"x-original-host",
    b"x-host",
    b"via",
    b"x-http-method",
    b"x-original-uri",
    b"x-request-uri",
    b"x-rewrite-uri",
    b"x-url-scheme",
    b"x-scheme",
    b"x-original-proto",
    b"front-end-https",
    b"x-arr-ssl",
    b"x-waws-unencoded-url",
    b"x-api-key",
    b"content-security-policy",
    b"strict-transport-security",
    b"x-frame-options",
    b"x-content-type-options",
    b"x-xss-protection",
    b"referrer-policy",
    b"permissions-policy",
    b"cross-origin-opener-policy",
    b"cross-origin-resource-policy",
    b"cross-origin-embedder-policy",
];

/// Client-identity headers a backend (or an auth layer in front of it)
/// may trust for the client IP or the authenticated user. At the edge
/// (`forwarded_for`) every one is client-spoofable, so all are dropped
/// and only the peer actually seen is substituted; in trusted-chain
/// mode (`forwarded_for` off) they pass through as the opt-in.
/// Prefixes cover the families: `x-forwarded-*`, `x-auth-request-*`
/// (oauth2-proxy style user/email/groups), `x-ssl-client-*` (client
/// certificate identity injected by a terminating proxy).
const IDENTITY_HEADERS: &[&[u8]] = &[
    b"forwarded",
    b"x-real-ip",
    b"true-client-ip",
    b"cf-connecting-ip",
    b"x-client-ip",
    b"x-original-ip",
    b"x-cluster-client-ip",
    b"fastly-client-ip",
    b"client-ip",
    b"x-remote-ip",
    b"x-remote-addr",
    b"x-proxyuser-ip",
    b"incap-client-ip",
    b"x-sucuri-clientip",
    b"x-azure-clientip",
    b"x-remote-user",
    b"remote-user",
    b"x-original-host",
    b"x-host",
    b"via",
];
const IDENTITY_PREFIXES: &[&[u8]] = &[b"x-forwarded-", b"x-auth-request-", b"x-ssl-client-"];

/// Method/URL/scheme override headers: they make the backend route a
/// different request than the one inspected, so they are stripped in
/// both modes, trusted chain included.
const OVERRIDE_HEADERS: &[&[u8]] = &[
    b"x-http-method-override",
    b"x-method-override",
    b"x-original-method",
    b"x-original-url",
    b"x-rewrite-url",
    b"x-http-method",
    b"x-original-uri",
    b"x-request-uri",
    b"x-rewrite-uri",
    b"x-url-scheme",
    b"x-scheme",
    b"x-original-proto",
    b"front-end-https",
    b"x-arr-ssl",
    b"x-waws-unencoded-url",
];

fn is_identity_header(k: &[u8]) -> bool {
    IDENTITY_HEADERS.iter().any(|x| k.eq_ignore_ascii_case(x))
        || IDENTITY_PREFIXES
            .iter()
            .any(|p| k.len() >= p.len() && k[..p.len()].eq_ignore_ascii_case(p))
}

fn is_override_header(k: &[u8]) -> bool {
    OVERRIDE_HEADERS.iter().any(|x| k.eq_ignore_ascii_case(x))
}

fn connection_names_protected(h: &Head) -> bool {
    list_tokens(h, b"connection").any(|t| {
        PROTECTED.contains(&t.as_slice())
            || t.starts_with(b"sec-")
            || t.starts_with(b"access-control-")
            || t.starts_with(b"x-forwarded-")
            || t.starts_with(b"x-auth-request-")
            || t.starts_with(b"x-ssl-client-")
    })
}

/// Headers not to forward: hop-by-hop ones plus any named in
/// `Connection`. Only the `Connection`-named tokens are materialized
/// (usually none); the fixed list is compared case-insensitively in
/// place instead of allocating a lowercased copy of every header
/// name and a Vec<Vec<u8>> of the fixed names per request/response.
fn conn_tokens(h: &Head) -> Vec<Vec<u8>> {
    list_tokens(h, b"connection").collect()
}

fn is_hop(k: &[u8], conn: &[Vec<u8>]) -> bool {
    HOP_BY_HOP.iter().any(|x| k.eq_ignore_ascii_case(x)) || conn.iter().any(|t| k.eq_ignore_ascii_case(t))
}

fn respond_block(c: &mut Conn, it: &Interruption) {
    match it.action {
        "drop" => {
            let _ = c.s.shutdown(Shutdown::Both);
        }
        "redirect" => {
            // the engine already percent-encodes; never let a byte break the head
            let loc: String = it.data.chars().filter(|ch| !ch.is_control()).collect();
            let st = if (300..400).contains(&it.status) {
                it.status
            } else {
                302
            };
            let _ = c.send(&simple_response(st, &format!("Location: {loc}\r\n")));
        }
        _ => {
            let st = if (200..600).contains(&it.status) {
                it.status
            } else {
                403
            };
            let _ = c.send(&simple_response(st, ""));
        }
    }
}

fn handle(
    waf: &Waf,
    stream: TcpStream,
    buf: Vec<u8>,
    accepted: Instant,
    head_complete: Instant,
    cfg: &ProxyConfig,
    shared: &Arc<Shared>,
) {
    let mut client = Conn {
        s: stream,
        buf,
        idle: cfg.timeout,
    };
    let mut slot = None;
    let mut mem = Reservation {
        shared: shared.clone(),
        held: 0,
    };
    if let Err(Fail::Status(st)) = proxy_one(waf, &mut client, accepted, head_complete, cfg, &mut mem, &mut slot) {
        let _ = client.send(&simple_response(st, ""));
    }
    if let Some(mut tx) = slot {
        tx.process_logging();
    }
}

fn addr_of(a: io::Result<SocketAddr>) -> (String, u16) {
    a.map(|a| (a.ip().to_string(), a.port()))
        .unwrap_or_else(|_| ("0.0.0.0".into(), 0))
}

fn proxy_one(
    waf: &Waf,
    client: &mut Conn,
    start: Instant,
    head_complete: Instant,
    cfg: &ProxyConfig,
    mem: &mut Reservation,
    slot: &mut Option<Transaction>,
) -> Result<(), Fail> {
    let head = read_head(client, cfg.max_head, cfg.max_headers, start + cfg.head_deadline, 431)?;
    let parts: Vec<&[u8]> = head.first_line.split(|b| *b == b' ').collect();
    if parts.len() != 3 || !valid_request_head(&parts, &head) {
        return Err(Fail::Status(400));
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.eq_ignore_ascii_case(b"CONNECT") && !cfg.allow_connect {
        // Refused before inspection/forwarding: the tunnel target is
        // arbitrary and post-2xx bytes are opaque (see allow_connect).
        return Err(Fail::Status(405));
    }
    let framing = request_framing(&head, version, cfg.max_body)?;
    let forward_target = origin_form(target, &head)?;

    // ---- phases 1-2 on the request exactly as received
    let tx = slot.insert(waf.new_transaction());
    let peer = addr_of(client.s.peer_addr());
    let local = addr_of(client.s.local_addr());
    tx.process_connection(&peer.0, peer.1, &local.0, local.1);
    tx.process_uri(
        target,
        &String::from_utf8_lossy(method),
        &String::from_utf8_lossy(version),
    );
    for (k, v) in &head.headers {
        tx.add_request_header(k, v);
    }
    if let Some(it) = tx.process_request_headers() {
        respond_block(client, &it);
        return Ok(());
    }
    if connection_names_protected(&head) {
        // Stripping these would forward something other than what was
        // inspected (no Host, no Content-Type, no credentials).
        return Err(Fail::Status(400));
    }
    if values(&head, b"expect").next().is_some() {
        let toks: Vec<Vec<u8>> = list_tokens(&head, b"expect").collect();
        if toks.is_empty() || toks.iter().any(|t| t != b"100-continue") {
            // RFC 9110 10.1.1: an expectation we do not understand is
            // answered 417, never silently dropped before forwarding.
            return Err(Fail::Status(417));
        }
    }
    let has_body = framing != Framing::None;
    if has_body && version != b"HTTP/1.0" && list_tokens(&head, b"expect").any(|t| t == b"100-continue") {
        // nginx semantics: answer only if no body byte was pre-read; give a
        // client that sends everything at once a moment, so it never sees an
        // interim response it did not wait for.
        if client.buf.is_empty() {
            let _ = client.fill(Instant::now() + Duration::from_millis(25));
        }
        if client.buf.is_empty() {
            client.send(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
    }
    if let Framing::Length(n) = framing {
        // ~1x the body (2x only when a post-phase-2 rule reads REQUEST_BODY)
        mem.ensure((n as usize).saturating_mul(tx.request_body_copies()))?;
    }
    let body = read_request_body(
        client,
        framing,
        cfg.max_body,
        head_complete + cfg.body_deadline,
        head_complete,
        cfg.timeout,
        cfg.body_min_rate,
        mem,
    )?;
    mem.ensure(body.len().saturating_mul(tx.request_body_copies()))?;
    // The WAF takes the buffer by value and returns it for forwarding:
    // no copy into the transaction, REQUEST_BODY aliases it.
    let (it, body) = tx.process_request_body_owned(body);
    if let Some(it) = it {
        respond_block(client, &it);
        return Ok(());
    }
    if values(&head, b"content-encoding").next().is_some() {
        // Every list element must be a coding token; an empty or invalid
        // Content-Encoding is parsed differently by different backends.
        let valid = values(&head, b"content-encoding")
            .all(|v| v.split(|b| *b == b',').all(|t| crate::body::is_token(trim_ows(t))));
        if !valid {
            return Err(Fail::Status(415));
        }
        if has_body && cfg.reject_encoded_bodies && list_tokens(&head, b"content-encoding").any(|t| t != b"identity") {
            // The rules saw only compressed bytes; a decompressing backend
            // would not. Refuse instead of forwarding an uninspected payload.
            return Err(Fail::Status(415));
        }
    }
    // ---- forward exactly what was inspected
    let addr = cfg
        .upstream
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .ok_or(Fail::Status(502))?;
    let up = TcpStream::connect_timeout(&addr, cfg.connect_timeout).map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut {
            Fail::Status(504)
        } else {
            Fail::Status(502)
        }
    })?;
    let _ = up.set_nodelay(true);
    let mut up = Conn {
        s: up,
        buf: Vec::new(),
        idle: cfg.upstream_timeout,
    };
    let drop_set = conn_tokens(&head);
    // Response-body inspection cannot read a compressed body (zero-dep
    // engine, no gzip decoder): do not invite one. Upstreams that still
    // encode are refused after phase 3 below.
    let inspect_response = waf.config().response_body_access && waf.config().engine != crate::rule::EngineMode::Off;
    let mut req = Vec::with_capacity(1024);
    req.extend_from_slice(method);
    req.push(b' ');
    req.extend_from_slice(forward_target.as_deref().unwrap_or(target));
    req.push(b' ');
    // Exotic well-formed versions were judged as received; forward 1.1.
    req.extend_from_slice(if unsupported_version(version) {
        b"HTTP/1.1"
    } else {
        version
    });
    req.extend_from_slice(b"\r\n");
    for (k, v) in &head.headers {
        // At the edge, client-supplied identity headers are spoofable:
        // drop them all and substitute the peer we actually saw.
        // Compared case-insensitively in place, no lowercased copy.
        let identity = cfg.forwarded_for && is_identity_header(k);
        // Method/URL override headers make the backend route a different
        // request than the one inspected: strip them so the backend sees
        // exactly the method and target the rules decided on.
        let override_hdr = is_override_header(k);
        if is_hop(k, &drop_set)
            || k.eq_ignore_ascii_case(b"expect")
            || identity
            || override_hdr
            || (inspect_response && k.eq_ignore_ascii_case(b"accept-encoding"))
        {
            continue;
        }
        req.extend_from_slice(k);
        req.extend_from_slice(b": ");
        req.extend_from_slice(v);
        req.extend_from_slice(b"\r\n");
    }
    if inspect_response {
        req.extend_from_slice(b"Accept-Encoding: identity\r\n");
    }
    if cfg.forwarded_for {
        req.extend_from_slice(format!("X-Forwarded-For: {}\r\n", peer.0).as_bytes());
        req.extend_from_slice(format!("X-Real-IP: {}\r\n", peer.0).as_bytes());
    }
    if has_body || matches!(method, b"POST" | b"PUT" | b"PATCH") {
        req.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    req.extend_from_slice(b"Connection: close\r\n\r\n");
    up.send_parts(&[&req, &body]).map_err(|_| Fail::Status(502))?;
    drop(body);
    // ---- response head, skipping 1xx interim responses
    let up_err = |f: Fail| match f {
        Fail::Status(408) => Fail::Status(504),
        _ => Fail::Status(502),
    };
    let up_deadline = Instant::now() + cfg.upstream_timeout;
    let (rhead, status) = loop {
        let h = read_head(&mut up, cfg.max_head, cfg.max_headers, up_deadline, 502).map_err(up_err)?;
        let status = valid_status_line(&h.first_line).ok_or(Fail::Status(502))?;
        match status {
            101 => return Err(Fail::Status(502)), // protocol upgrades are not proxied
            100..=199 => continue,
            _ => break (h, status),
        }
    };
    for (k, v) in &rhead.headers {
        if !crate::body::is_token(k) || ctl_in_value(v) {
            return Err(Fail::Status(502)); // no response splitting through the proxy
        }
        tx.add_response_header(k, v);
    }
    let rproto = String::from_utf8_lossy(&rhead.first_line[..8]).into_owned();
    if let Some(it) = tx.process_response_headers(status, &rproto) {
        respond_block(client, &it);
        return Ok(());
    }
    if connection_names_protected(&rhead) {
        return Err(Fail::Status(502));
    }
    let rframing = response_framing(&rhead, method, status)?;
    if rframing != Framing::None && tx.response_body_inspected() {
        // Phase 4 would inspect compressed bytes while the client
        // decompresses the real payload: refuse, never relay unread.
        let encoded = values(&rhead, b"content-encoding").any(|v| {
            v.split(|b| *b == b',')
                .any(|t| !trim_ows(t).eq_ignore_ascii_case(b"identity"))
        });
        if encoded {
            return Err(Fail::Status(502));
        }
    }
    let mut reader = BodyReader::new(rframing);
    // Total deadline for the response body from its head: an upstream
    // trickling one byte per idle window cannot hold the worker forever.
    let resp_deadline = Instant::now() + cfg.upstream_timeout;

    // ---- phase 4 on the inspection window; the remainder is streamed
    let mut window = Vec::new();
    let mut more = !reader.finished;
    if tx.response_body_inspected() {
        let limit = tx.response_body_limit().saturating_add(1);
        while more && window.len() < limit {
            let room = limit - window.len();
            more = reader.read(&mut up, resp_deadline, &mut window, room).map_err(up_err)?;
            mem.ensure(window.capacity())?;
        }
        mem.ensure(window.len().saturating_mul(tx.response_body_copies()))?;
        let (it, w) = tx.process_response_body_owned(window);
        window = w;
        if let Some(it) = it {
            respond_block(client, &it);
            return Ok(());
        }
    } else if let Some(it) = tx.process_response_body() {
        respond_block(client, &it);
        return Ok(());
    }
    // ---- deliver
    let out_framing = match rframing {
        Framing::None => Framing::None,
        _ if !more => Framing::Length(window.len() as u64),
        Framing::Length(n) => Framing::Length(n),
        _ if version != b"HTTP/1.0" => Framing::Chunked,
        _ => Framing::Close,
    };
    let rdrop = conn_tokens(&rhead);
    let head_or_304 = method.eq_ignore_ascii_case(b"HEAD") || status == 304;
    let mut out = Vec::with_capacity(1024);
    // we are the client's HTTP/1.1 server, whatever the upstream spoke
    out.extend_from_slice(b"HTTP/1.1");
    out.extend_from_slice(&rhead.first_line[8..]);
    out.extend_from_slice(b"\r\n");
    let mut emitted_cl = false;
    for (k, v) in &rhead.headers {
        // HEAD/304 keep the informational Content-Length of the
        // representation, at most one (validated in response_framing)
        let keep = k.eq_ignore_ascii_case(b"content-length") && head_or_304 && !emitted_cl;
        if keep {
            emitted_cl = true;
        }
        if is_hop(k, &rdrop) && !keep {
            continue;
        }
        out.extend_from_slice(k);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    match out_framing {
        Framing::Length(n) => out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        Framing::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        _ => {}
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    // Head + inspection window (+ chunk framing/terminator when the body
    // is already complete) leave as one vectored write; body slices are
    // sent in place, never copied into an output buffer.
    let chunked = out_framing == Framing::Chunked;
    let hdr = if chunked && !window.is_empty() {
        format!("{:x}\r\n", window.len())
    } else {
        String::new()
    };
    let crlf: &[u8] = if chunked && !window.is_empty() { b"\r\n" } else { b"" };
    let terminator: &[u8] = if chunked && !more { b"0\r\n\r\n" } else { b"" };
    client.send_parts(&[&out, hdr.as_bytes(), &window, crlf, terminator])?;
    let terminated = !terminator.is_empty();
    drop(window);
    let send_framed = |client: &mut Conn, data: &[u8]| -> Result<(), Fail> {
        if !chunked {
            client.send(data)
        } else if data.is_empty() {
            Ok(())
        } else {
            client.send_parts(&[format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"])
        }
    };
    // stream the uninspected remainder (ProcessPartial semantics)
    let mut piece = Vec::with_capacity(64 * 1024);
    while more {
        piece.clear();
        match reader.read(&mut up, resp_deadline, &mut piece, 64 * 1024) {
            Ok(m) => more = m,
            Err(_) => {
                // upstream broke mid-body: the client must not see a complete response
                let _ = client.s.shutdown(Shutdown::Both);
                return Ok(());
            }
        }
        send_framed(client, &piece)?;
    }
    if chunked && !terminated {
        client.send(b"0\r\n\r\n")?;
    }
    Ok(())
}

/// `HTTP/1.0|1.1 NNN [reason]` with a printable reason; returns the status.
fn valid_status_line(l: &[u8]) -> Option<u16> {
    if l.len() < 12 || &l[..7] != b"HTTP/1." || !matches!(l[7], b'0' | b'1') || l[8] != b' ' {
        return None;
    }
    let code = &l[9..12];
    if !code.iter().all(|c| c.is_ascii_digit()) || (l.len() > 12 && l[12] != b' ') || ctl_in_value(l) {
        return None;
    }
    std::str::from_utf8(code)
        .ok()?
        .parse()
        .ok()
        .filter(|s| (100..600).contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(input: &[u8]) -> Result<(Vec<u8>, bool), Fail> {
        let mut c = Chunked::new();
        let mut out = Vec::new();
        let used = c.feed(input, &mut out, usize::MAX)?;
        assert!(used <= input.len());
        Ok((out, c.state == CState::Done))
    }

    #[test]
    fn head_backoff_grows_to_cap() {
        assert_eq!(head_backoff(0), Duration::ZERO);
        assert_eq!(head_backoff(HEAD_FREE_POLLS - 1), Duration::ZERO);
        assert_eq!(head_backoff(HEAD_FREE_POLLS), Duration::from_millis(1));
        assert_eq!(head_backoff(HEAD_FREE_POLLS + 4), Duration::from_millis(4));
        assert_eq!(head_backoff(10_000), Duration::from_millis(HEAD_MAX_BACKOFF_MS));
    }

    #[test]
    fn chunked_strict() {
        assert_eq!(dec(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), (b"hello".to_vec(), true));
        assert_eq!(
            dec(b"5;ext=1\r\nhello\r\n0\r\nX-T: 1\r\n\r\n").unwrap(),
            (b"hello".to_vec(), true)
        );
        assert_eq!(dec(b"5 ;e\r\nhello\r\n0\r\n\r\n").unwrap(), (b"hello".to_vec(), true));
        // incremental: byte by byte gives the same result
        let mut c = Chunked::new();
        let mut out = Vec::new();
        for b in b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n" {
            assert_eq!(c.feed(&[*b], &mut out, usize::MAX).unwrap(), 1);
        }
        assert_eq!(out, b"abcde");
        assert_eq!(c.state, CState::Done);
        for bad in [
            &b"5\r\nhelloXX0\r\n\r\n"[..], // missing CRLF after data
            b"+5\r\nhello\r\n0\r\n\r\n",   // sign
            b"-0\r\n\r\n",                 // sign
            b"0x5\r\nhello\r\n0\r\n\r\n",  // prefix
            b" 5\r\nhello\r\n0\r\n\r\n",   // leading space
            b"5 x\r\nhello\r\n0\r\n\r\n",  // junk after size
            b"5\nhello\r\n0\r\n\r\n",      // bare LF
            b"fffffffffffffffff\r\n",      // 17 hex digits: overflow
            b"\r\n",                       // empty size
            b"0\r\nbad trailer\r\n\r\n",   // trailer without ':'
            b"0\r\nBad Name: x\r\n\r\n",   // trailer name not a token
        ] {
            assert_eq!(
                dec(bad).err(),
                Some(Fail::Status(400)),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let long = [b"1;".as_slice(), &[b'a'; MAX_CHUNK_LINE]].concat();
        assert_eq!(dec(&long).err(), Some(Fail::Status(400)));
    }

    fn head(lines: &[(&str, &str)]) -> Head {
        Head {
            first_line: b"POST / HTTP/1.1".to_vec(),
            headers: lines
                .iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect(),
        }
    }

    #[test]
    fn framing_rules() {
        let m = 1000;
        let rf = |h: &[(&str, &str)], v: &[u8]| request_framing(&head(h), v, m);
        assert_eq!(
            rf(&[("Transfer-Encoding", "chunked")], b"HTTP/1.1"),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            rf(&[("Transfer-Encoding", " Chunked ")], b"HTTP/1.1"),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            rf(&[("Transfer-Encoding", "gzip, chunked")], b"HTTP/1.1"),
            Err(Fail::Status(501))
        );
        assert_eq!(
            rf(&[("Transfer-Encoding", "chunked, gzip")], b"HTTP/1.1"),
            Err(Fail::Status(400))
        );
        assert_eq!(
            rf(&[("Transfer-Encoding", "xchunked")], b"HTTP/1.1"),
            Err(Fail::Status(400))
        );
        assert_eq!(rf(&[("Transfer-Encoding", "")], b"HTTP/1.1"), Err(Fail::Status(400)));
        assert_eq!(
            rf(&[("Transfer-Encoding", "chunked")], b"HTTP/1.0"),
            Err(Fail::Status(400))
        );
        assert_eq!(
            rf(
                &[("Transfer-Encoding", "chunked"), ("Content-Length", "3")],
                b"HTTP/1.1"
            ),
            Err(Fail::Status(400))
        );
        assert_eq!(
            rf(
                &[("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "chunked")],
                b"HTTP/1.1"
            ),
            Err(Fail::Status(501))
        );
        assert_eq!(
            rf(&[("Content-Length", "99999999999999999999999")], b"HTTP/1.1"),
            Err(Fail::Status(400))
        );
        assert_eq!(
            rf(&[("Content-Length", "1"), ("Content-Length", "2")], b"HTTP/1.1"),
            Err(Fail::Status(400))
        );
        assert_eq!(rf(&[("Content-Length", "1001")], b"HTTP/1.1"), Err(Fail::Status(413)));
        assert_eq!(rf(&[("Content-Length", "10")], b"HTTP/1.1"), Ok(Framing::Length(10)));
        assert_eq!(rf(&[], b"HTTP/1.1"), Ok(Framing::None));
        let resp = |h: &[(&str, &str)], m: &[u8], s: u16| response_framing(&head(h), m, s);
        assert_eq!(resp(&[("Content-Length", "10")], b"HEAD", 200), Ok(Framing::None));
        assert_eq!(resp(&[], b"GET", 200), Ok(Framing::Close));
        assert_eq!(resp(&[("Content-Length", "5")], b"GET", 304), Ok(Framing::None));
        assert_eq!(resp(&[], b"CONNECT", 200), Ok(Framing::None));
        assert_eq!(
            resp(&[("Transfer-Encoding", "gzip, chunked")], b"GET", 200),
            Err(Fail::Status(502))
        );
        // HEAD/304/204: CL validated (single numeric) even with no body
        assert_eq!(
            resp(&[("Content-Length", "5"), ("Content-Length", "5")], b"HEAD", 200),
            Err(Fail::Status(502))
        );
        assert_eq!(resp(&[("Content-Length", "abc")], b"GET", 304), Err(Fail::Status(502)));
        assert_eq!(resp(&[("Content-Length", "5, 5")], b"GET", 204), Err(Fail::Status(502)));
        assert_eq!(resp(&[("Content-Length", "5")], b"GET", 304), Ok(Framing::None));
    }

    #[test]
    fn version_authority_and_protected_connection() {
        assert!(unsupported_version(b"HTTP/9.9"));
        assert!(unsupported_version(b"HTTP/2.0"));
        assert!(unsupported_version(b"HTTP/1.2"));
        assert!(!unsupported_version(b"HTTP/1.0"));
        assert!(!unsupported_version(b"HTTP/1.1"));
        assert!(!unsupported_version(b"HTTP/0.9"));
        assert!(valid_authority(b"example.com:443"));
        assert!(valid_authority(b"[::1]:443"));
        assert!(!valid_authority(b"example.com"));
        assert!(!valid_authority(b"example.com:0"));
        assert!(!valid_authority(b"example.com:99999"));
        assert!(!valid_authority(b"/x:443"));
        assert!(!valid_authority(b"user@example.com:443"));
        let h = head(&[("Host", "a")]);
        let ok = |line: &[u8]| {
            let parts: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
            valid_request_head(&parts, &h)
        };
        assert!(ok(b"GET /x HTTP/1.1"));
        assert!(ok(b"OPTIONS * HTTP/1.1"));
        assert!(ok(b"CONNECT example.com:443 HTTP/1.1"));
        assert!(!ok(b"GET example.com:443 HTTP/1.1"));
        assert!(!ok(b"GET ftp://a/x HTTP/1.1"));
        // Well-formed exotic version passes transport (CRS 920430 judges
        // it as received; forwarding normalizes to HTTP/1.1).
        assert!(ok(b"GET / HTTP/2.0"));
        assert!(!ok(b"GET / HTTP/0.9"));
        assert!(!ok(b"GET / JUNK/1.0"));
        assert!(connection_names_protected(&head(&[("Connection", "close, Host")])));
        assert!(connection_names_protected(&head(&[("Connection", "Sec-Fetch-Site")])));
        assert!(!connection_names_protected(&head(&[(
            "Connection",
            "keep-alive, X-Custom-Hop"
        )])));
    }

    #[test]
    fn absolute_form() {
        let h = head(&[("Host", "example.com")]);
        assert_eq!(origin_form(b"/x?y", &h), Ok(None));
        assert_eq!(origin_form(b"http://example.com", &h), Ok(Some(b"/".to_vec())));
        assert_eq!(origin_form(b"HTTP://EXAMPLE.com/a?b", &h), Ok(Some(b"/a?b".to_vec())));
        assert_eq!(origin_form(b"http://example.com?q", &h), Ok(Some(b"/?q".to_vec())));
        assert_eq!(origin_form(b"http://evil.com/a", &h), Err(Fail::Status(400)));
        assert_eq!(origin_form(b"http://example.com@evil.com/", &h), Err(Fail::Status(400)));
    }

    #[test]
    fn status_lines() {
        assert_eq!(valid_status_line(b"HTTP/1.1 200 OK"), Some(200));
        assert_eq!(valid_status_line(b"HTTP/1.0 204"), Some(204));
        assert_eq!(valid_status_line(b"HTTP/1.1 200 OK\x0bSet-Cookie: x"), None);
        assert_eq!(valid_status_line(b"HTTP/2 200 OK"), None);
        assert_eq!(valid_status_line(b"HTTP/1.2 200 OK"), None);
        assert_eq!(valid_status_line(b"HTTP/1.1 2000 OK"), None);
        assert_eq!(valid_status_line(b"HTTP/1.1 099 X"), None);
    }

    /// Randomized: split points never change the result (incremental ==
    /// one-shot), random mutations never panic, and anything accepted
    /// decodes to exactly the bytes that were encoded.
    #[test]
    fn chunked_fuzz_incremental_equals_oneshot() {
        let mut seed = 0x2545f4914f6cdd1du64;
        let mut rnd = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n.max(1)
        };
        for _ in 0..3000 {
            let mut enc = Vec::new();
            let mut plain = Vec::new();
            for _ in 0..rnd(6) {
                let n = 1 + rnd(40) as usize;
                let data: Vec<u8> = (0..n).map(|_| rnd(256) as u8).collect();
                enc.extend_from_slice(format!("{n:x}").as_bytes());
                if rnd(3) == 0 {
                    enc.extend_from_slice(b";x=y");
                }
                enc.extend_from_slice(b"\r\n");
                enc.extend_from_slice(&data);
                enc.extend_from_slice(b"\r\n");
                plain.extend_from_slice(&data);
            }
            enc.extend_from_slice(b"0\r\n\r\n");
            // mutate one byte in a third of the cases
            let mutated = rnd(3) == 0;
            if mutated {
                let i = rnd(enc.len() as u64) as usize;
                enc[i] = rnd(256) as u8;
            }
            let one = dec(&enc);
            let mut c = Chunked::new();
            let mut out = Vec::new();
            let mut pos = 0;
            let mut inc = Ok(());
            while pos < enc.len() && c.state != CState::Done {
                let step = 1 + rnd(7) as usize;
                let end = (pos + step).min(enc.len());
                match c.feed(&enc[pos..end], &mut out, usize::MAX) {
                    Ok(used) => pos += used,
                    Err(e) => {
                        inc = Err(e);
                        break;
                    }
                }
            }
            match (&one, &inc) {
                (Ok((o, done)), Ok(())) => {
                    assert_eq!(*o, out);
                    assert_eq!(*done, c.state == CState::Done);
                    if !mutated && *done {
                        assert_eq!(*o, plain);
                    }
                }
                (Err(a), Err(b)) => assert_eq!(a, b),
                _ => panic!("incremental and one-shot disagree: {one:?} vs {inc:?}"),
            }
        }
    }

    #[test]
    fn head_parsing() {
        let h = parse_head(b"GET / HTTP/1.1\r\nHost:  a.b \t\r\nX: 1\nY:2", 10, 431).unwrap();
        assert_eq!(h.headers[0].1, b"a.b");
        assert_eq!(h.headers.len(), 3);
        assert_eq!(
            parse_head(b"GET / HTTP/1.1\r\nNoColon", 10, 431).err(),
            Some(Fail::Status(400))
        );
        assert_eq!(
            parse_head(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2", 1, 431).err(),
            Some(Fail::Status(431))
        );
    }
}

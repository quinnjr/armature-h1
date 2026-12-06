//! The thread-per-core server.
//!
//! N pinned OS threads, each running a `current_thread` runtime. On Unix each
//! thread owns its own `SO_REUSEPORT` listener. The kernel spreads accepts by
//! address hash, not load, so a worker that accepts while holding at least two
//! more open connections than the least loaded one it finds hands the socket
//! over before serving anything on it. Once
//! a connection is being served it never migrates cores — which is what makes
//! per-core date caches and service state safe to keep non-atomic.

use crate::Limits;
use crate::conn::{ConnConfig, LocalShutdown};
use crate::service::{H1Service, Transport};
use crate::tls::{H2Fallback, Preface, UpgradeConsumer, is_h2c_preface};
use crate::write::DateCache;
use bytes::{Bytes, BytesMut};
use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// How long a worker stands down after `accept` returns a *resource* error.
///
/// See [`accept_backoff_warranted`] for which errors those are, and the accept
/// arm of `worker_loop` for why standing down at all is the point. The pause is
/// raced against the shutdown signal, so its length is not shutdown latency —
/// but it is still deliberately short, because it is time this core spends
/// listening to nobody.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

/// How long [`Server::serve_with`] waits for every spawned worker to reach its
/// accept loop before calling the startup failed.
///
/// Reaching it takes a thread spawn and a runtime build — microseconds in the
/// ordinary case — so this is sized for a badly oversubscribed machine rather
/// than for the expected cost. Nothing waits it out on a healthy start: the
/// check finishes the moment the last worker registers.
const WORKER_START_TIMEOUT: Duration = Duration::from_secs(5);

/// `EPROTO` on this platform, where its value is known.
///
/// `accept` reports it for a connection whose handshake failed underneath us —
/// per-connection and transient, exactly like `ECONNABORTED`. Rust maps no
/// distinct [`io::ErrorKind`] to it, so the raw number is the only way to tell
/// it apart from a listener that has genuinely broken. `None` on a platform
/// whose value is not spelled out here, which only means such an error is
/// treated as worth backing off from — the conservative direction.
#[cfg(any(target_os = "linux", target_os = "android"))]
const EPROTO: Option<i32> = Some(71);
#[cfg(any(target_os = "macos", target_os = "ios"))]
const EPROTO: Option<i32> = Some(100);
#[cfg(target_os = "freebsd")]
const EPROTO: Option<i32> = Some(92);
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
const EPROTO: Option<i32> = None;

/// Whether an `accept` error is one to stand down after.
///
/// The distinction matters more than it looks. A resource error — the fd table
/// full, the kernel out of buffers — leaves the listener readable, so re-polling
/// it immediately yields the same error at whatever rate this core can manage,
/// starving the connections already being served on the same current-thread
/// runtime. A *per-connection* error does not: the client sent an RST between
/// the SYN-ACK and the `accept`, or its handshake failed, and the next accept is
/// as likely to succeed as any other. Pausing for those would let one peer
/// looping connect-then-RST at line rate cap a worker at one accept per backoff
/// period — turning a defence against fd exhaustion into a denial-of-service
/// primitive with a far lower price tag. nginx and libuv make the same split,
/// and for the same reason.
///
/// An unrecognized error backs off, so a listener failure this list has never
/// seen still gets the pause rather than a spin.
fn accept_backoff_warranted(e: &io::Error) -> bool {
    match e.kind() {
        io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::Interrupted
        | io::ErrorKind::TimedOut => false,
        _ => !matches!((EPROTO, e.raw_os_error()), (Some(p), Some(r)) if p == r),
    }
}

/// Socket-level tuning.
#[derive(Clone, Debug)]
pub struct TcpConfig {
    /// Disable Nagle's algorithm. On for a request/response protocol, where
    /// delaying a small response to coalesce it helps nobody.
    pub nodelay: bool,
    /// Listen backlog.
    pub backlog: i32,
    /// Use `SO_REUSEPORT` so each worker owns its own listener.
    ///
    /// With this off on Unix, the workers share one listening socket, each
    /// accepting on its own clone of it.
    ///
    /// Platforms without `SO_REUSEPORT` (Windows, Solaris, illumos) ignore this
    /// and always use a single acceptor: one listener that only worker 0
    /// accepts on, serving each connection itself or handing it to the least
    /// loaded worker over a channel. A clone accepting on Windows was observed
    /// to block in `accept()` for good, so it is not an option there. That
    /// accept path is one thread's throughput, and worker 0 is a single point
    /// of failure: if it panics or exits before shutdown, the listener closes
    /// with it, so the server stops (the other workers drain) and
    /// [`Server::serve`] returns an error naming the cause, instead of
    /// continuing without anything accepting.
    pub reuse_port: bool,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            nodelay: true,
            backlog: 1024,
            reuse_port: true,
        }
    }
}

/// Server configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Address to bind.
    pub addr: SocketAddr,
    /// Worker threads. Defaults to the available parallelism.
    pub workers: usize,
    /// Per-connection limits and deadlines.
    pub limits: Limits,
    /// Socket tuning.
    pub tcp: TcpConfig,
    /// Deadline coarsening granularity.
    pub tick: Duration,
    /// Pin each worker to a core.
    pub pin_cores: bool,
    /// Value for the `Server` field, or none to omit it.
    ///
    /// `None` by default: a `Server` field only fingerprints the implementation
    /// (and its version, if you put one there) for an attacker. Set it with
    /// [`Config::server_name`] when you want one. A value that is not a valid
    /// field value (CR, LF, NUL) is dropped at write time.
    pub server_name: Option<Bytes>,
    /// How long to let in-flight requests finish after a shutdown signal.
    ///
    /// A cap, not a wait: connections idle between requests close at once when
    /// shutdown begins, and one with a request in flight answers it with
    /// `Connection: close` and then closes. Only a request that does not finish
    /// within this long is cut off.
    ///
    /// A connection that has sent only part of a request head counts as having a
    /// request in flight. It is held until the grace ends and then closed without
    /// a response, unless its own header deadline fires first and answers 408.
    pub shutdown_grace: Duration,
    /// Detect the h2c prior-knowledge preface on plaintext connections and route
    /// it to the HTTP/2 fallback.
    ///
    /// Costs one small read before the first request is parsed, so it is opt-in.
    pub detect_h2c: bool,
    /// TLS, when serving HTTPS.
    #[cfg(feature = "tls")]
    pub tls: Option<std::sync::Arc<rustls::ServerConfig>>,
}

impl Config {
    /// A default configuration for `addr`.
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            workers: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            limits: Limits::default(),
            tcp: TcpConfig::default(),
            tick: Duration::from_millis(100),
            pin_cores: true,
            server_name: None,
            shutdown_grace: Duration::from_secs(10),
            detect_h2c: false,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// Detect the h2c prior-knowledge preface on plaintext connections.
    pub fn detect_h2c(mut self, on: bool) -> Self {
        self.detect_h2c = on;
        self
    }

    /// Serve TLS with this rustls configuration.
    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: std::sync::Arc<rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Set the worker count.
    pub fn workers(mut self, n: usize) -> Self {
        self.workers = n.max(1);
        self
    }

    /// Set the per-connection limits.
    ///
    /// `limits.max_headers` above [`crate::limits::MAX_HEADERS_CEILING`] is
    /// clamped to that ceiling, with a `tracing::warn!` — the parser's fixed
    /// scratch array cannot serve more than that regardless of configuration.
    pub fn limits(mut self, mut limits: Limits) -> Self {
        limits.clamp_max_headers();
        self.limits = limits;
        self
    }

    /// Set the `Server` field value. Omitted unless this is called.
    pub fn server_name(mut self, name: Bytes) -> Self {
        self.server_name = Some(name);
        self
    }

    /// Enable or disable core pinning.
    pub fn pin_cores(mut self, on: bool) -> Self {
        self.pin_cores = on;
        self
    }
}

/// A handle for stopping a running server.
///
/// `Clone + Send`, since it must cross into the thread that decides to stop.
#[derive(Clone, Debug)]
pub struct ServerHandle {
    tx: watch::Sender<bool>,
}

impl ServerHandle {
    /// Signal every worker to stop accepting and drain.
    ///
    /// Safe to call before [`Server::serve`] starts: the flag is set on the
    /// channel itself, and each worker checks its current value before its
    /// first accept, so a server told to stop before it began stops without
    /// ever accepting.
    pub fn shutdown(&self) {
        // `send_replace`, not `send`. `send` fails and **leaves the value
        // unchanged** when no receiver exists, which is precisely the state
        // between `bind` and `serve` — the workers have not subscribed yet, so
        // a shutdown in that window would be silently discarded and
        // `is_shutting_down` would go on reporting false. `send_replace` sets
        // the value regardless of who is listening.
        //
        // Idempotent by construction: replacing `true` with `true` is the same
        // state.
        let _ = self.tx.send_replace(true);
    }

    /// Whether shutdown has been signalled.
    pub fn is_shutting_down(&self) -> bool {
        *self.tx.borrow()
    }
}

/// How listeners are distributed across workers.
enum Listeners {
    /// One listener per worker, via `SO_REUSEPORT`.
    PerWorker(Vec<std::net::TcpListener>),
    /// One listener, accepted on by every worker through its own `try_clone`.
    ///
    /// Used on Unix when `TcpConfig::reuse_port` is off. The clones share one
    /// open file description, which works there.
    Cloned(std::net::TcpListener),
    /// One listener, for platforms without `SO_REUSEPORT` (see
    /// [`reuse_port_supported`]).
    ///
    /// Only worker 0 accepts on it; the others are fed through the handoff
    /// channels [`Balance`] already uses.
    ///
    /// It is not cloned per worker. Observed on Windows: a worker accepting on
    /// a `try_clone` of the listener can block inside `accept()` for good
    /// although the clone was set non-blocking, so it never sees shutdown and
    /// strands every connection handed to it. A std-only repro (24 threads,
    /// each setting its own clone non-blocking and looping on `accept`; no
    /// tokio or mio) left a thread blocked in 9 of 10 runs. That the cause is
    /// `WSADuplicateSocket` giving each clone its own non-blocking mode is a
    /// guess consistent with those runs, not something they establish.
    ///
    /// Worker 0 is therefore a single point of failure. If it ends before
    /// shutdown (a panic, or an early return), an [`AcceptorGuard`] signals the
    /// same shutdown as [`ServerHandle::shutdown`], and `serve` returns an
    /// error naming the panic rather than leaving workers alive with nothing
    /// to accept.
    Shared(std::net::TcpListener),
}

/// A bound, not-yet-serving server.
pub struct Server {
    cfg: Config,
    listeners: Listeners,
    local_addr: SocketAddr,
    tx: watch::Sender<bool>,
}

impl Server {
    /// Bind according to `cfg`.
    ///
    /// Binding happens here rather than in [`serve`](Self::serve) so that
    /// [`local_addr`](Self::local_addr) is available before serving starts —
    /// which is what lets a test bind port 0 and then connect to it.
    pub fn bind(cfg: Config) -> io::Result<Self> {
        let (listeners, local_addr) = if cfg.tcp.reuse_port && reuse_port_supported() {
            let mut v = Vec::with_capacity(cfg.workers);
            let mut addr = cfg.addr;
            for i in 0..cfg.workers {
                let l = bind_one(addr, &cfg.tcp, true)?;
                if i == 0 {
                    // With port 0, the first bind picks the port; the rest must
                    // join that same port or they would each get their own.
                    addr = l.local_addr()?;
                }
                v.push(l);
            }
            (Listeners::PerWorker(v), addr)
        } else {
            let l = bind_one(cfg.addr, &cfg.tcp, false)?;
            let addr = l.local_addr()?;
            if reuse_port_supported() {
                // `reuse_port` was turned off: each worker accepts on a clone.
                (Listeners::Cloned(l), addr)
            } else {
                tracing::debug!(
                    workers = cfg.workers,
                    "no SO_REUSEPORT on this platform: worker 0 accepts and hands \
                     connections to the other workers"
                );
                (Listeners::Shared(l), addr)
            }
        };

        let (tx, _) = watch::channel(false);
        Ok(Self {
            cfg,
            listeners,
            local_addr,
            tx,
        })
    }

    /// The concrete bound address, with port 0 resolved.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// A handle for stopping this server.
    pub fn handle(&self) -> ServerHandle {
        ServerHandle {
            tx: self.tx.clone(),
        }
    }

    /// Serve until shutdown, blocking the calling thread.
    ///
    /// Connections this crate will not serve — a negotiated `h2`, or an h2c
    /// preface — are closed, as is one a handler upgrades with status 101. Use
    /// [`serve_with_fallback`](Self::serve_with_fallback) to route HTTP/2
    /// somewhere, and [`serve_with`](Self::serve_with) to also consume upgrades.
    ///
    /// `make` runs once per worker thread to produce that worker's service. Note
    /// the bounds: the *factory* is `Send`, because it crosses thread boundaries
    /// at startup; the *service* it produces is not, because it never does. That
    /// asymmetry is what lets per-core service state be non-atomic.
    pub fn serve<F, S>(self, make: F) -> io::Result<()>
    where
        F: Fn() -> S + Send + Clone + 'static,
        S: H1Service + 'static,
    {
        self.serve_with_fallback(make, || CloseH2)
    }

    /// Serve until shutdown, routing HTTP/2 connections to a fallback.
    ///
    /// `make_fallback` runs once per worker, like `make`, and for the same reason:
    /// the factory crosses thread boundaries at startup, the fallback it produces
    /// never does — so a fallback may hold non-`Send` state.
    ///
    /// An upgraded connection is still closed; use [`serve_with`](Self::serve_with)
    /// to consume those too.
    pub fn serve_with_fallback<F, S, G, H>(self, make: F, make_fallback: G) -> io::Result<()>
    where
        F: Fn() -> S + Send + Clone + 'static,
        S: H1Service + 'static,
        G: Fn() -> H + Send + Clone + 'static,
        H: H2Fallback + 'static,
    {
        self.serve_with(make, make_fallback, || CloseUpgrade)
    }

    /// Serve until shutdown, with both exits off the HTTP/1 path plugged.
    ///
    /// `make_upgrade` produces this worker's [`UpgradeConsumer`], which receives
    /// the transport whenever a handler answers an upgrade request with 101 —
    /// the WebSocket handoff. It runs once per worker with the same `Send`
    /// factory / non-`Send` product asymmetry as `make` and `make_fallback`.
    ///
    /// A handler that never reads the request body to its end forfeits the
    /// handoff and the connection closes instead, on **both** backends: the
    /// unread bytes are still on the wire, and the consumer would read them as
    /// the peer's first post-upgrade frames.
    ///
    /// A handler that *retains* a still-live [`Body`](crate::service::Body)
    /// past its response forfeits it too, but only on the default (native)
    /// backend, where the body holds a second handle on the transport and two
    /// readers on one socket is not a state this crate will produce. Under
    /// `hyper-backend` the body is a channel endpoint rather than a borrow of
    /// the socket, so there is no live handle to detect and the upgrade
    /// proceeds; `BACKENDS.md` records that divergence, and this crate's
    /// rendered documentation is built with that feature enabled. Drain the
    /// body and drop it before answering 101 and neither rule can bite.
    /// See [`Connection::serve`](crate::conn::Connection::serve).
    ///
    /// # Examples
    ///
    /// The shape to copy is the three factories: each is a `Fn` that is `Send`
    /// and `Clone` because it is handed to every worker thread, while what it
    /// returns stays on one worker and need not be either.
    ///
    /// ```no_run
    /// use armature_h1::{CloseH2, Config, HeaderId, Request, Response, Server};
    /// use armature_h1::{UpgradeConsumer, Upgraded};
    /// use bytes::Bytes;
    /// use std::future::Future;
    /// use std::pin::Pin;
    /// use std::rc::Rc;
    /// use tokio::io::AsyncWriteExt;
    ///
    /// async fn handler(mut req: Request) -> Response {
    ///     // Drain the body, *then* drop it. Dropping it unread forfeits the
    ///     // handoff: the bytes it never read are still on the wire and would
    ///     // reach the consumer as `Upgraded::buffered`, which is documented as
    ///     // the peer's first post-upgrade frames.
    ///     while let Some(Ok(_)) = req.body.chunk().await {}
    ///     drop(req.body);
    ///     Response::new(101)
    ///         .header(HeaderId::Connection, Bytes::from_static(b"upgrade"))
    ///         .header(HeaderId::Upgrade, Bytes::from_static(b"raw"))
    /// }
    ///
    /// /// Non-`Send` on purpose: an upgrade consumer never leaves its worker.
    /// struct Sessions {
    ///     count: Rc<std::cell::Cell<u64>>,
    /// }
    ///
    /// impl UpgradeConsumer for Sessions {
    ///     fn handle(&self, upgraded: Upgraded) -> Pin<Box<dyn Future<Output = ()>>> {
    ///         self.count.set(self.count.get() + 1);
    ///         Box::pin(async move {
    ///             let Upgraded { mut io, buffered, peer: _ } = upgraded;
    ///             // `buffered` before `io`, always: see `UpgradeConsumer`.
    ///             let _ = io.write_all(&buffered).await;
    ///         })
    ///     }
    /// }
    ///
    /// let server = Server::bind(Config::new("127.0.0.1:8080".parse().unwrap()))?;
    /// // Blocks until `server.handle().shutdown()` is called.
    /// server.serve_with(
    ///     || handler,
    ///     || CloseH2,
    ///     || Sessions { count: Rc::new(std::cell::Cell::new(0)) },
    /// )?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn serve_with<F, S, G, H, U, C>(
        self,
        make: F,
        make_fallback: G,
        make_upgrade: U,
    ) -> io::Result<()>
    where
        F: Fn() -> S + Send + Clone + 'static,
        S: H1Service + 'static,
        G: Fn() -> H + Send + Clone + 'static,
        H: H2Fallback + 'static,
        U: Fn() -> C + Send + Clone + 'static,
        C: UpgradeConsumer + 'static,
    {
        let Server {
            cfg, listeners, tx, ..
        } = self;

        let core_ids = if cfg.pin_cores {
            core_affinity::get_core_ids().unwrap_or_default()
        } else {
            Vec::new()
        };

        // Each worker gets its own listener under SO_REUSEPORT, or a clone of the
        // one listener on Unix with `reuse_port` off. Where SO_REUSEPORT does
        // not exist, worker 0 gets the one listener and the rest `None`: they
        // serve only what is handed to them (see `Listeners::Shared` for why
        // the listener is not cloned).
        let shared = matches!(listeners, Listeners::Shared(_));
        let per_worker: Vec<Option<std::net::TcpListener>> = match listeners {
            Listeners::PerWorker(v) => v.into_iter().map(Some).collect(),
            Listeners::Cloned(one) => (0..cfg.workers)
                .map(|_| match one.try_clone() {
                    Ok(l) => Some(l),
                    Err(e) => {
                        // A missing acceptor beats a crashed server, so this
                        // stays a skip rather than a hard failure, but it must
                        // be visible. The worker still serves what the others
                        // hand it.
                        tracing::warn!(error = %e, "failed to clone the shared listener for a worker; that worker will not accept");
                        None
                    }
                })
                .collect(),
            Listeners::Shared(l) => std::iter::once(Some(l))
                .chain((1..cfg.workers).map(|_| None))
                .collect(),
        };

        // Subscribed once, before any worker starts, and cloned per worker. A
        // `subscribe()` inside the loop would mark the sender's *current* value
        // as already seen, so a `shutdown()` landing midway through the loop
        // would stop the workers subscribed before it and leave the rest
        // accepting forever — `serve` would then block in `join` with
        // `is_shutting_down()` reporting true. A clone inherits the seen
        // version from this one, taken before anything can be signalled.
        let base_rx = tx.subscribe();

        // Liveness, not statistics. A worker that dies between the spawn and its
        // first accept — a runtime that will not build, a listener that will not
        // register — used to do so silently, and the join loop below cannot tell
        // "never started" from "started and then stopped". So each worker
        // announces itself once, the instant its listener is registered, and the
        // count is checked before this function commits to blocking on the
        // survivors. Without it, twelve of sixteen workers can die at startup
        // and the only evidence is a fleet quietly serving at a quarter of the
        // capacity it logged.
        let started = Arc::new(AtomicUsize::new(0));

        let (balance, mut inboxes) = Balance::new(per_worker.len(), cfg.limits.max_connections);
        let balance = Arc::new(balance);

        // Set by the guard below when the accepting worker of a shared
        // listener ends without having been told to.
        let acceptor_failed = Arc::new(AtomicBool::new(false));

        let mut handles = Vec::with_capacity(cfg.workers);
        for (worker, std_listener) in per_worker.into_iter().enumerate() {
            let cfg = cfg.clone();
            let make = make.clone();
            let make_fallback = make_fallback.clone();
            let make_upgrade = make_upgrade.clone();
            let rx = base_rx.clone();
            let core = core_ids.get(worker).copied();
            let started = started.clone();
            let balance = balance.clone();
            let inbox = inboxes[worker].take();
            let Some(inbox) = inbox else { continue };
            // Only the worker that holds the one shared listener. Under
            // `SO_REUSEPORT` every worker owns a listener, and losing one
            // leaves the rest serving.
            let acceptor_watch =
                (shared && worker == 0).then(|| (tx.clone(), acceptor_failed.clone()));

            let spawned = std::thread::Builder::new()
                .name(format!("h1-{worker}"))
                .spawn(move || {
                    // Built here, on the worker's own thread, so that it runs
                    // when this thread ends however it ends: a panic unwinds
                    // through it. Were it built by the spawner, a failed spawn
                    // would drop it there and report a death that never
                    // happened.
                    let _acceptor_guard =
                        acceptor_watch.map(|(tx, failed)| AcceptorGuard { tx, failed });
                    if let Some(core) = core {
                        // Best effort: a container may forbid it, and failing
                        // to pin costs locality, not correctness.
                        core_affinity::set_for_current(core);
                    }
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            // The thread is about to end without ever having
                            // accepted anything. Said here because this is the
                            // only place that knows *why*; the count `started`
                            // never reaches is what makes it actionable.
                            tracing::error!(
                                error = %e,
                                worker,
                                "worker could not build its runtime and will not serve"
                            );
                            return;
                        }
                    };
                    rt.block_on(worker_loop(
                        std_listener,
                        make,
                        make_fallback,
                        make_upgrade,
                        cfg,
                        rx,
                        Startup {
                            worker,
                            started: &started,
                            peers: Peers { balance, inbox },
                        },
                    ));
                });

            match spawned {
                Ok(h) => handles.push(h),
                Err(e) => {
                    // The workers spawned before this one are already accepting
                    // on the bound port. Returning the error on its own would
                    // leave them there — invisible, unjoinable, and holding the
                    // port — so a caller that logs the failure and retries
                    // `bind` would end up with two generations of workers
                    // serving one address. Stop them and wait for them out
                    // before admitting the failure.
                    tracing::error!(error = %e, worker, "failed to spawn a worker; stopping the ones already started");
                    let _ = tx.send_replace(true);
                    join_all(handles);
                    return Err(e);
                }
            }
        }

        // Every worker that was spawned must reach its accept loop. Checked
        // here rather than after the join, because the failure this catches is
        // precisely the one that never reaches a join: the survivors go on
        // accepting forever, so a post-join check on a half-dead server is a
        // check that never runs.
        let expected = handles.len();
        let deadline = std::time::Instant::now() + WORKER_START_TIMEOUT;
        while started.load(Ordering::Acquire) < expected {
            if std::time::Instant::now() >= deadline {
                let live = started.load(Ordering::Acquire);
                tracing::error!(
                    started = live,
                    expected,
                    "workers failed to reach their accept loop; stopping the ones that did"
                );
                let _ = tx.send_replace(true);
                join_all(handles);
                return Err(io::Error::other(format!(
                    "only {live} of {expected} workers reached their accept loop"
                )));
            }
            // Polled rather than spun: a busy wait would burn the very core a
            // struggling worker is trying to start on. The loop exits in
            // microseconds on a healthy start; only a failure waits out the
            // deadline.
            std::thread::sleep(Duration::from_millis(1));
        }

        let panicked = join_all(handles);
        if !panicked.is_empty() {
            // A panicked worker took its listener with it, so the server has
            // been serving on fewer cores than it reported ever since. Returning
            // it beats logging it and returning `Ok`: `Ok` is what a supervisor
            // reads as a clean, intentional shutdown.
            return Err(io::Error::other(format!(
                "{} worker thread(s) panicked: {}",
                panicked.len(),
                panicked.join("; ")
            )));
        }
        if acceptor_failed.load(Ordering::Acquire) {
            // Not a panic, so nothing above names it: the accepting worker
            // returned early, and the guard stopped the rest.
            return Err(io::Error::other(
                "the worker accepting on the shared listener (h1-0) exited before shutdown, \
                 so the server was stopped",
            ));
        }
        Ok(())
    }
}

/// Stops the server when the worker accepting on a shared listener ends.
///
/// That worker holds the only listener (see `Listeners::Shared`). When it dies
/// the listener closes with it while every other worker stays alive, parked
/// on a handoff channel nothing feeds any more: the server accepts nothing,
/// `serve` blocks in `join`, and a supervisor sees a healthy process. The
/// guard turns that into the same shutdown [`ServerHandle::shutdown`]
/// signals, so the other workers drain and `serve` returns an error.
struct AcceptorGuard {
    tx: watch::Sender<bool>,
    failed: Arc<AtomicBool>,
}

impl Drop for AcceptorGuard {
    fn drop(&mut self) {
        // The worker only leaves its loop after seeing the signal, so a clean
        // stop finds it already set. Anything else is a death.
        if !*self.tx.borrow() {
            self.failed.store(true, Ordering::Release);
            tracing::error!(
                panicking = std::thread::panicking(),
                "the worker accepting on the shared listener exited before shutdown; \
                 nothing can accept any more, so the server is stopping"
            );
        }
        let _ = self.tx.send_replace(true);
    }
}

/// Join every worker, returning one `"<thread>: <panic message>"` entry for
/// each that ended in a panic.
///
/// The entries are the whole point: `let _ = h.join()` discards the one signal
/// there is that a worker died rather than stopped, and the message is what
/// lets the caller's error say which worker and why.
fn join_all(handles: Vec<std::thread::JoinHandle<()>>) -> Vec<String> {
    let mut panicked = Vec::new();
    for h in handles {
        let name = h.thread().name().unwrap_or("worker").to_owned();
        if let Err(payload) = h.join() {
            let message = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".to_owned());
            panicked.push(format!("{name}: {message}"));
        }
    }
    if !panicked.is_empty() {
        tracing::error!(panicked = ?panicked, "worker thread(s) panicked");
    }
    panicked
}

/// What a worker needs in order to be accounted for at startup.
///
/// One parameter rather than two because they are one concern: the index names
/// which worker a failure log is about, and the counter is how the spawning
/// thread learns there was no failure.
struct Startup<'a> {
    /// This worker's index, matching its thread name.
    worker: usize,
    /// Incremented once, when this worker's listener is registered.
    started: &'a AtomicUsize,
    /// This worker's share of cross-worker balancing.
    peers: Peers,
}

/// A connection handed from the worker that accepted it to another.
type Handoff = (std::net::TcpStream, SocketAddr);

/// Connection counts and handoff channels shared by every worker.
///
/// `SO_REUSEPORT` spreads connections by a hash of their addresses, not by
/// load, so a handful of long-lived keep-alive connections can land 5/5/3/3
/// on four workers and leave two cores a third idle — measurably behind a
/// work-stealing server at low connection counts. Every worker still accepts
/// from its own socket, so the accept path takes no shared lock; a worker
/// that accepts while holding at least [`HANDOFF_MARGIN`] more connections
/// than the least loaded one it finds (see [`Balance::pick`]) passes the
/// socket to that one instead of serving it. Counts are open connections, handoffs in
/// flight included, which is what keeps two workers from both handing to the
/// same idle one in a burst.
///
/// Every count change goes through [`reserve`](Self::reserve), which never
/// takes a worker past `cap`: picking a worker and counting the connection
/// against it is one compare-and-swap, so concurrent acceptors cannot all pile
/// onto the same nearly-full worker. That keeps `Limits::max_connections` an
/// exact per-worker bound, as it was when each worker counted only itself.
struct Balance {
    open: Box<[PaddedCount]>,
    inbox: Box<[tokio::sync::mpsc::UnboundedSender<Handoff>]>,
    /// Per worker, woken whenever a slot of that worker's is released — by
    /// any thread, since another worker gives back a slot it reserved on this
    /// one when a handoff fails. A worker parked at its cap waits on it.
    freed: Box<[PaddedNotify]>,
    cap: usize,
}

/// One worker's open-connection count, alone on its cache line.
///
/// Every worker writes its own count on each open and close and reads all of
/// them on each accept; packed together, those writes would bounce one line
/// between every core on the machine.
#[repr(align(128))]
struct PaddedCount(AtomicUsize);

/// One worker's slot-freed signal, alone on its cache line for the same
/// reason as [`PaddedCount`]: every connection close notifies its worker's.
#[repr(align(128))]
struct PaddedNotify(tokio::sync::Notify);

/// How often a worker parked because every worker is at its cap looks again.
///
/// Its own slot-freed signal wakes it at once; a slot freed on another worker
/// does not, so this bounds how long the room appearing elsewhere goes unused.
/// Only reached when the whole server is full.
const FULL_RECHECK: Duration = Duration::from_millis(50);

/// What a worker uses to take part in balancing.
struct Peers {
    balance: Arc<Balance>,
    inbox: tokio::sync::mpsc::UnboundedReceiver<Handoff>,
}

/// How many more connections the accepting worker must hold than the least
/// loaded one before it hands a connection over.
///
/// A handoff is not free — the socket leaves this reactor and joins another,
/// with a channel send and a cross-thread wake between, and leaves the core
/// that took its interrupt. Under churn, counts jitter by one constantly, and
/// a margin of one would pay that on most accepts for a balance
/// `SO_REUSEPORT` already roughly gives. Two keeps every worker within two of
/// the least loaded, which is what the skew this exists for (5/5/3/3, or
/// worse) needs, and leaves the fast path local.
const HANDOFF_MARGIN: usize = 2;

/// How many other workers `pick` looks at on a machine with more than
/// `PICK_SAMPLES + 1` of them; with that many or fewer it looks at all.
const PICK_SAMPLES: usize = 3;

/// xorshift64: the per-worker sampler for `pick`. Not for anything that needs
/// unpredictability — only for spreading probes across workers.
fn next_random(state: &std::cell::Cell<u64>) -> u64 {
    let mut x = state.get();
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state.set(x);
    x
}

/// A count no live worker reaches, so a retired worker is never the least
/// loaded. Not `usize::MAX`: in-flight decrements must not wrap it.
const RETIRED: usize = usize::MAX / 2;

/// One worker's handoff receivers, taken by the worker as it starts.
type Inboxes = Vec<Option<tokio::sync::mpsc::UnboundedReceiver<Handoff>>>;

impl Balance {
    fn new(workers: usize, cap: usize) -> (Self, Inboxes) {
        let (senders, receivers): (Vec<_>, Vec<_>) = (0..workers)
            .map(|_| {
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                (tx, Some(rx))
            })
            .unzip();
        let open = (0..workers)
            .map(|_| PaddedCount(AtomicUsize::new(0)))
            .collect();
        (
            Self {
                open,
                inbox: senders.into_boxed_slice(),
                freed: (0..workers)
                    .map(|_| PaddedNotify(tokio::sync::Notify::new()))
                    .collect(),
                cap: cap.max(1),
            },
            receivers,
        )
    }

    /// Whether any worker is below its cap.
    fn has_room(&self) -> bool {
        (0..self.open.len()).any(|i| self.count(i) < self.cap)
    }

    fn count(&self, worker: usize) -> usize {
        self.open[worker].0.load(Ordering::Relaxed)
    }

    /// Count one more connection against `worker`, unless that would take it
    /// past the cap (a retired worker is always past it).
    fn reserve(&self, worker: usize) -> bool {
        let count = &self.open[worker].0;
        let mut n = count.load(Ordering::Relaxed);
        while n < self.cap {
            match count.compare_exchange_weak(n, n + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(seen) => n = seen,
            }
        }
        false
    }

    /// Give back a slot taken with [`reserve`](Self::reserve).
    fn release(&self, worker: usize) {
        self.open[worker].0.fetch_sub(1, Ordering::Relaxed);
        self.freed[worker].0.notify_one();
    }

    /// Find a slot for a connection `me` just accepted: the worker
    /// [`pick`](Self::pick) chooses, else `me`, else anyone with room. `None`
    /// when every worker is at its cap.
    fn place(&self, me: usize, rng: &std::cell::Cell<u64>) -> Option<usize> {
        let target = self.pick(me, rng);
        if target != me && self.reserve(target) {
            return Some(target);
        }
        if self.reserve(me) {
            return Some(me);
        }
        (0..self.open.len()).find(|&i| self.reserve(i))
    }

    /// The worker that should serve a connection `me` just accepted: the
    /// least-loaded one, if `me` holds at least [`HANDOFF_MARGIN`] more
    /// connections than it; otherwise `me`.
    fn pick(&self, me: usize, rng: &std::cell::Cell<u64>) -> usize {
        let mine = self.count(me);
        // No worker can be `HANDOFF_MARGIN` below this one: the answer is
        // known without touching anyone else's cache line — which on a lightly
        // loaded server is most accepts.
        if mine < HANDOFF_MARGIN {
            return me;
        }
        let mut best = me;
        let mut best_open = mine;
        let mut consider = |i: usize| {
            let n = self.count(i);
            if n < best_open {
                best = i;
                best_open = n;
            }
        };
        let workers = self.open.len();
        if workers <= PICK_SAMPLES + 1 {
            (0..workers).for_each(&mut consider);
        } else {
            // Each count sits on a line its owner dirties on every open and
            // close; reading all of them would cost an accept one cache miss
            // per core. A few random others find a much less loaded worker
            // about as reliably (the power of d choices) at a fixed cost.
            for _ in 0..PICK_SAMPLES {
                consider((next_random(rng) % workers as u64) as usize);
            }
        }
        if mine.saturating_sub(best_open) >= HANDOFF_MARGIN {
            best
        } else {
            me
        }
    }
    /// Take `worker` out of the running for handoffs, for good.
    fn retire(&self, worker: usize) {
        self.open[worker].0.store(RETIRED, Ordering::Relaxed);
    }
}

/// One worker's accept loop.
///
/// `std_listener` is `None` for a worker that accepts nothing itself and serves
/// only the connections handed to it (see `Listeners::Shared`).
async fn worker_loop<F, S, G, H, U, C>(
    std_listener: Option<std::net::TcpListener>,
    make: F,
    make_fallback: G,
    make_upgrade: U,
    cfg: Config,
    mut rx: watch::Receiver<bool>,
    startup: Startup<'_>,
) where
    F: Fn() -> S,
    S: H1Service + 'static,
    G: Fn() -> H,
    H: H2Fallback + 'static,
    U: Fn() -> C,
    C: UpgradeConsumer + 'static,
{
    let Startup {
        worker,
        started,
        peers: Peers { balance, mut inbox },
    } = startup;
    // The listener arrives non-blocking: `bind_one` sets that, and a failure to
    // is a startup error from `Server::bind`.
    let listener = match std_listener {
        None => None,
        Some(l) => match TcpListener::from_std(l) {
            Ok(l) => Some(l),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    worker,
                    "worker could not register its listener and will not serve"
                );
                return;
            }
        },
    };
    // Announced before the shutdown flag is ever read, so a server stopped
    // before it started still counts every worker as having started — the check
    // in `serve_with` is about workers that *died*, not about how long they then
    // went on to live.
    started.fetch_add(1, Ordering::Release);

    // Per-core state: created once here, shared by every connection on this
    // thread, and never touched by another. No atomics, no locks.
    let mut limits = cfg.limits.clone();
    let cfg = Rc::new(cfg);
    // Defense in depth: `Config::limits` already clamps on the way in, but
    // `cfg.limits` can also be set directly since `Config`'s fields are
    // public, so the parser's fixed scratch array still needs protecting
    // here.
    limits.clamp_max_headers();
    let conn_cfg = Rc::new(ConnConfig {
        limits,
        tick: cfg.tick,
        server_name: cfg.server_name.clone(),
    });
    // The one flag this worker's connections read. Only this function holds a
    // receiver of the shared channel; see `LocalShutdown`.
    let shutdown = LocalShutdown::new();
    let ctx = Rc::new(WorkerCtx {
        service: Rc::new(make()),
        fallback: Rc::new(make_fallback()),
        upgrades: Rc::new(make_upgrade()),
        conn_cfg,
        date: Rc::new(RefCell::new(DateCache::new())),
        cfg: cfg.clone(),
        shutdown: shutdown.clone(),
    });

    let local = tokio::task::LocalSet::new();

    // Per-worker connection cap, counted in `balance`: each connection's slot
    // is released when its task ends, which wakes this loop through
    // `balance.freed` if it was parked at the cap.
    let max_connections = cfg.limits.max_connections.max(1);
    // Seeded per worker so their samples differ; never zero, which xorshift
    // would never leave.
    let rng = std::cell::Cell::new(0x9E37_79B9_7F4A_7C15 ^ (worker as u64 + 1));
    // Serve one connection on this worker. Its slot was already counted —
    // by this worker on accept, or by the one that handed it over.
    let serve = |stream: tokio::net::TcpStream, peer: SocketAddr| {
        let ctx = ctx.clone();
        let slot = ConnSlot {
            balance: balance.clone(),
            worker,
        };
        tokio::task::spawn_local(async move {
            // Held for the task's life; released on drop,
            // including when the drain timeout cancels it.
            let _slot = slot;
            dispatch(stream, ctx, peer).await;
        });
    };
    // Adopt a connection another worker handed over.
    let adopt = |(std_stream, peer): Handoff| match tokio::net::TcpStream::from_std(std_stream) {
        Ok(stream) => serve(stream, peer),
        Err(e) => {
            // Counted by the sender; uncount it, or this worker looks busier
            // than it is for the rest of its life.
            balance.release(worker);
            tracing::debug!(error = %e, worker, "could not register a handed-off connection");
        }
    };
    // A connection accepted with nowhere to put it, at most one per worker:
    // with it held, this worker accepts nothing more until it is placed.
    let mut pending: Option<Handoff> = None;
    // Place a detached connection: on this worker, on another, or — with
    // every worker at its cap — nowhere yet, handing it back to be held. A
    // send fails only when the target has exited, which retires it for good,
    // so this ends.
    let route = |mut handoff: Handoff| -> Option<Handoff> {
        loop {
            // Not `?`: `None` from this closure means "placed", and the
            // connection must come back to be held, not be dropped.
            let Some(target) = balance.place(worker, &rng) else {
                return Some(handoff);
            };
            if target == worker {
                adopt(handoff);
                return None;
            }
            match balance.inbox[target].send(handoff) {
                Ok(()) => return None,
                Err(back) => {
                    balance.retire(target);
                    handoff = back.0;
                }
            }
        }
    };

    local
        .run_until(async {
            loop {
                // Checked at the top of every iteration rather than only on
                // `changed()`. A shutdown signalled *before* this worker's
                // receiver existed is already the channel's current value and
                // will never produce a transition, so a transition-only loop
                // would accept forever on a server the caller has already
                // stopped. `changed()` still covers the signal arriving while
                // this worker is parked in `select!`.
                if *rx.borrow() {
                    break;
                }
                // A connection accepted when every worker turned out to be full
                // is held, not closed, and placed first once there is room.
                if let Some(held) = pending.take() {
                    pending = route(held);
                }
                // At its own cap, a worker still accepts while any other has
                // room: `place` hands the connection over. Only with every
                // worker full — or one connection already held for want of
                // room — does it stop, and new connections wait in the listen
                // backlog instead of on a core that cannot serve them.
                if pending.is_some()
                    || (balance.count(worker) >= max_connections && !balance.has_room())
                {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        _ = balance.freed[worker].0.notified() => {}
                        // A handoff reserved its slot before it was sent, so
                        // serving it never takes this worker past the cap.
                        Some(handoff) = inbox.recv() => adopt(handoff),
                        () = tokio::time::sleep(FULL_RECHECK) => {}
                    }
                    continue;
                }
                tokio::select! {
                    changed = rx.changed() => {
                        // `Err` means every sender is gone, which can only
                        // happen once nobody can ever signal shutdown again;
                        // treat it as the signal rather than spinning on a
                        // channel that will never yield.
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    Some(handoff) = inbox.recv() => adopt(handoff),
                    // Accepting at its own cap only because another worker had
                    // room: look again now and then, so that once every worker
                    // fills up this one parks above — leaving new connections
                    // in its backlog — rather than accepting them only to
                    // close them.
                    () = tokio::time::sleep(FULL_RECHECK),
                        if balance.count(worker) >= max_connections => {}
                    accepted = accept_on(listener.as_ref()) => {
                        let (stream, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(e) if !accept_backoff_warranted(&e) => {
                                // The connection died, not the listener. Retry
                                // at once — see `accept_backoff_warranted` for
                                // why pausing here would be a gift to whoever
                                // is generating the aborts. `debug!`, and
                                // deliberately: one `warn!` per RST is itself a
                                // log-flood vector, and this is a line an
                                // ordinary busy server emits.
                                tracing::debug!(error = %e, worker, "accept failed on a connection that went away");
                                continue;
                            }
                            Err(e) => {
                                // Not a `continue`. A resource failure — the fd
                                // table full, `EMFILE`/`ENFILE` — leaves the
                                // listener readable, so re-polling it straight
                                // away yields the same error at whatever rate
                                // this core can manage. Thread-per-core means
                                // one such loop per core, and they would starve
                                // the `LocalSet` tasks serving the connections
                                // already accepted on the same current-thread
                                // runtime: a leaked-fd burst would take the box
                                // down rather than merely refuse new work. The
                                // pause is short enough that a brief squeeze
                                // costs nothing measurable and long enough that
                                // a persistent one leaves the core to its real
                                // job.
                                tracing::warn!(error = %e, worker, "accept failed; pausing before the next attempt");
                                // Raced against the signal rather than awaited
                                // bare. At 10 ms the difference is nothing; the
                                // point is that raising `ACCEPT_BACKOFF` later
                                // must not silently become shutdown latency,
                                // multiplied by however many workers are in the
                                // same state.
                                tokio::select! {
                                    _ = tokio::time::sleep(ACCEPT_BACKOFF) => {}
                                    _ = rx.changed() => {}
                                }
                                continue;
                            }
                        };
                        if cfg.tcp.nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        match balance.place(worker, &rng) {
                            // The fast path: served here, never leaving this
                            // reactor.
                            Some(target) if target == worker => serve(stream, peer),
                            Some(target) => match stream.into_std() {
                                // Out of this runtime's reactor and into the
                                // target's. Socket options set above stay with
                                // the socket.
                                Ok(std_stream) => {
                                    if let Err(back) =
                                        balance.inbox[target].send((std_stream, peer))
                                    {
                                        // The target has exited.
                                        balance.retire(target);
                                        pending = route(back.0);
                                    }
                                }
                                Err(e) => {
                                    balance.release(target);
                                    tracing::debug!(error = %e, worker, "could not detach a connection to hand off");
                                }
                            },
                            // Every worker filled up between this one's check
                            // and the accept. Hold it rather than close it or
                            // exceed a cap.
                            None => match stream.into_std() {
                                Ok(std_stream) => pending = Some((std_stream, peer)),
                                Err(e) => tracing::debug!(error = %e, worker, "could not hold an accepted connection"),
                            },
                        }
                    }
                }
            }
        })
        .await;

    // Passed on to this worker's connections. From here they wind down on their
    // own, reading a flag no other thread touches. Set before the drain below,
    // and so also for a connection adopted from the inbox after this point.
    shutdown.trigger();

    // No new connections for this worker from here on, its own or handed over:
    // retired, it is never picked, and a sender racing the close gets its
    // connection back and serves it itself. Connections already queued were
    // accepted before shutdown like any other, so they are served within the
    // grace window rather than reset.
    //
    // Inside the `LocalSet`: serving one spawns its task there, and outside of
    // `run_until` there is no `LocalSet` to spawn on.
    balance.retire(worker);
    inbox.close();
    local
        .run_until(async {
            // `recv`, not `try_recv`: a send that already passed the open
            // check can still be landing, and `try_recv` would report the
            // channel empty under it. After `close`, `recv` returns every
            // message that made it in and only then `None`.
            // One held for want of room was accepted before shutdown too.
            if let Some(held) = pending.take() {
                balance.open[worker].0.fetch_add(1, Ordering::Relaxed);
                adopt(held);
            }
            while let Some(handoff) = inbox.recv().await {
                // Retiring overwrote the count; recount so the slot's release
                // on close has something to release. RETIRED is far enough
                // from overflow.
                balance.open[worker].0.fetch_add(1, Ordering::Relaxed);
                adopt(handoff);
            }
        })
        .await;
    // Drain: give in-flight connections a bounded window to finish.
    let _ = tokio::time::timeout(cfg.shutdown_grace, local).await;
}

/// Accept on `listener`, or never complete for a worker that has none.
async fn accept_on(
    listener: Option<&TcpListener>,
) -> io::Result<(tokio::net::TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

/// One open connection's claim on its worker's [`Limits::max_connections`].
struct ConnSlot {
    balance: Arc<Balance>,
    worker: usize,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        // Wakes this worker if it is parked at its cap.
        self.balance.release(self.worker);
    }
}

/// Everything one worker holds for the lifetime of the thread.
///
/// These six were once six arguments to `dispatch`, cloned one by one on every
/// accept. None of them varies per connection — they are the worker, not the
/// connection — so they live behind a single `Rc` and the accept itself now
/// costs one refcount bump and one pointer move rather than six of each. The
/// inner `Rc`s stay because [`crate::backend::serve_connection`] is public and
/// takes them individually: `serve_h1` still clones three of them per
/// connection, but that is once per connection on a path that is already
/// setting up buffers, not once per accept in the loop that must keep up with
/// the listener.
struct WorkerCtx<S, H, C> {
    service: Rc<S>,
    fallback: Rc<H>,
    upgrades: Rc<C>,
    conn_cfg: Rc<ConnConfig>,
    date: Rc<RefCell<DateCache>>,
    cfg: Rc<Config>,
    /// This worker's shutdown flag, for each connection to wind itself down by.
    shutdown: LocalShutdown,
}

/// Decide what protocol a connection speaks, then serve or hand it off.
///
/// With TLS off and h2c detection off — the default — this reduces to serving
/// HTTP/1 directly, with no extra read on the fast path.
async fn dispatch<S, H, C>(
    stream: tokio::net::TcpStream,
    ctx: Rc<WorkerCtx<S, H, C>>,
    peer: SocketAddr,
) where
    S: H1Service + 'static,
    H: H2Fallback + 'static,
    C: UpgradeConsumer + 'static,
{
    #[cfg(feature = "tls")]
    if let Some(tls) = ctx.cfg.tls.clone() {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        // The handshake is deadlined by the same limit that governs the request
        // head, because until it completes there is no `TlsStream` for the
        // connection's own timeouts to be armed against. Without this, a peer
        // that connects and then says nothing — or stops halfway through a
        // ClientHello — holds a task and an fd for as long as it likes, and
        // under `SO_REUSEPORT` it can aim every such socket at one worker.
        //
        // One deadline from the accept, covering the wait for the first byte
        // too, and a worker that is shutting down closes a connection that has
        // sent nothing instead of waiting out the grace period for it.
        let deadline = header_deadline(ctx.cfg.limits.header_timeout);
        match tokio::time::timeout_at(deadline, first_byte_or_shutdown(&stream, &ctx.shutdown))
            .await
        {
            Ok(true) => {}
            Ok(false) => return,
            Err(_) => {
                tracing::debug!(
                    %peer,
                    timeout = ?ctx.cfg.limits.header_timeout,
                    "TLS handshake timed out"
                );
                return;
            }
        }
        let handshake = tokio::time::timeout_at(deadline, acceptor.accept(stream));
        // Neither a failed handshake nor an expired one is a protocol error we
        // can report over HTTP; the peer gets a TLS alert from rustls, or
        // nothing at all, and the socket closes. That is the right answer for
        // the *peer* and the wrong one for the operator, who otherwise has
        // nothing to turn on when a misordered certificate chain makes every
        // connection fail identically. So both are said at `debug!`: a scanner
        // must not be able to flood `warn!`, but something has to exist.
        let tls_stream = match handshake.await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::debug!(%peer, error = %e, "TLS handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(
                    %peer,
                    timeout = ?ctx.cfg.limits.header_timeout,
                    "TLS handshake timed out"
                );
                return;
            }
        };
        let is_h2 = crate::tls::negotiated_h2(tls_stream.get_ref().1);
        if is_h2 {
            // Nothing has been read past the handshake, so there is no buffered
            // application data to forward.
            ctx.fallback
                .handle(Box::new(tls_stream), Bytes::new(), Some(peer))
                .await;
        } else {
            serve_h1(tls_stream, &ctx, Bytes::new(), peer).await;
        }
        return;
    }

    if ctx.cfg.detect_h2c {
        match peek_preface(stream, &ctx.cfg, &ctx.shutdown).await {
            Some((stream, buffered, Preface::Http2)) => {
                // The preface is part of the HTTP/2 stream and cannot be re-read
                // from the socket, so it must travel with the connection.
                ctx.fallback
                    .handle(Box::new(stream), buffered, Some(peer))
                    .await;
            }
            Some((stream, buffered, _)) => {
                serve_h1(stream, &ctx, buffered, peer).await;
            }
            None => {}
        }
        return;
    }

    serve_h1(stream, &ctx, Bytes::new(), peer).await;
}

/// The instant `after` from now, for a deadline that spans several awaits.
///
/// Checked, as `tokio::time::timeout` is: `Duration::MAX` is how an embedder
/// switches a deadline off, and a plain `+` would panic on it.
fn header_deadline(after: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(after)
        .unwrap_or_else(|| now + Duration::from_secs(86_400 * 365 * 30))
}

/// Wait until `stream` has something to read, or the worker is shutting down
/// first. `false` means shutdown, with nothing to read.
///
/// A connection that has sent no byte yet is not a request in flight, so it
/// does not hold shutdown for the grace period. Shutdown is only believed after
/// one yield, so the reactor is polled and a byte that is already on the socket
/// is seen: that connection is in flight, and is served.
async fn first_byte_or_shutdown(stream: &tokio::net::TcpStream, shutdown: &LocalShutdown) -> bool {
    // `peek`, not `readable`: readiness can be reported spuriously (observed on
    // Windows, where a fresh socket looked readable at once), whereas `peek`,
    // like a read, waits until there is a byte or the peer has closed. It takes
    // nothing off the socket.
    let mut byte = [0u8; 1];
    tokio::select! {
        biased;
        _ = stream.peek(&mut byte) => return true,
        () = shutdown.signalled() => {}
    }
    tokio::task::yield_now().await;
    tokio::select! {
        biased;
        _ = stream.peek(&mut byte) => true,
        () = std::future::ready(()) => false,
    }
}

/// Read just enough to classify a plaintext connection.
///
/// Returns `None` if the peer closed or errored before deciding. `NeedMore` at
/// EOF is reported as `Http1`, so a client that opens a connection and says
/// nothing is handled by the HTTP/1 path's idle timeout rather than being routed
/// to a fallback that has no bytes to work with.
///
/// Also `None` when the worker begins shutting down before the peer has sent a
/// single byte: nothing is in flight on such a connection. Once a byte has
/// arrived the connection is classified and served as usual.
async fn peek_preface(
    mut stream: tokio::net::TcpStream,
    cfg: &Config,
    shutdown: &LocalShutdown,
) -> Option<(tokio::net::TcpStream, Bytes, Preface)> {
    let mut buf = BytesMut::with_capacity(crate::tls::H2C_PREFACE.len());
    // One deadline for the whole preface, not one per read: re-arming per read
    // let a peer dribble a matching byte every `header_timeout` and hold the
    // connection slot for 24 of them.
    //
    let deadline = header_deadline(cfg.limits.header_timeout);
    // Nothing has arrived yet, so nothing is in flight: a shutdown ends the
    // wait. From the first byte on, the connection is served.
    match tokio::time::timeout_at(deadline, first_byte_or_shutdown(&stream, shutdown)).await {
        Ok(true) => {}
        Ok(false) | Err(_) => return None,
    }
    loop {
        match is_h2c_preface(&buf) {
            Preface::NeedMore => {}
            decided => return Some((stream, buf.freeze(), decided)),
        }
        let read = tokio::time::timeout_at(deadline, stream.read_buf(&mut buf));
        match read.await {
            Ok(Ok(0)) => {
                // EOF mid-prefix: let the HTTP/1 path deal with it.
                return Some((stream, buf.freeze(), Preface::Http1));
            }
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}

/// Serve one HTTP/1 connection to completion.
async fn serve_h1<IO, S, H, C>(io: IO, ctx: &WorkerCtx<S, H, C>, buffered: Bytes, peer: SocketAddr)
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
    S: H1Service + 'static,
    C: UpgradeConsumer + 'static,
{
    // A clean close and an I/O error are the same outcome for the *peer* — the
    // connection is over and there is nobody left to tell. They are not the same
    // outcome for the operator: a write failure, a framing desync and a write
    // timeout all used to look exactly like a client hanging up politely.
    //
    // An upgraded transport goes to the connection consumer, which is
    // `CloseUpgrade` unless the caller plugged one in via `serve_with`.
    let served = crate::backend::serve_connection_until_shutdown(
        io,
        ctx.service.clone(),
        ctx.conn_cfg.clone(),
        ctx.date.clone(),
        buffered,
        Some(peer),
        ctx.shutdown.clone(),
    )
    .await;

    match served {
        Ok(Some(upgraded)) => ctx.upgrades.handle(upgraded).await,
        Ok(None) => {}
        // `debug!` throughout: one line per connection is a level an operator
        // opts into, and any peer can produce these at will.
        Err(e) => match e.kind() {
            // The ordinary ways a client leaves. Nothing happened that anyone
            // needs to know about.
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe => {}
            // Its own line because it is its own diagnosis: a reader that
            // stalled or a peer that stopped consuming what we were writing,
            // rather than a peer that went away.
            io::ErrorKind::TimedOut => {
                tracing::debug!(%peer, "connection hit a deadline and was closed");
            }
            _ => {
                tracing::debug!(%peer, error = %e, "connection ended with an I/O error");
            }
        },
    }
}

/// An [`H2Fallback`] that closes the connection.
///
/// The default. Closing is the honest outcome: mis-serving an HTTP/2 stream
/// through an HTTP/1 parser would produce nonsense, and there is nothing useful
/// to reply with over a protocol we do not speak.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloseH2;

impl H2Fallback for CloseH2 {
    fn handle(
        &self,
        io: Box<dyn Transport>,
        buffered: Bytes,
        _peer: Option<SocketAddr>,
    ) -> Pin<Box<dyn Future<Output = ()>>> {
        Box::pin(async move {
            drop(buffered);
            drop(io);
        })
    }
}

/// An [`UpgradeConsumer`] that closes the transport.
///
/// The default, and what [`Server`] did unconditionally before `serve_with`
/// existed. Closing is the honest outcome for a handoff with no destination:
/// the alternative is a socket left open that nothing will ever read.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloseUpgrade;

impl UpgradeConsumer for CloseUpgrade {
    fn handle(&self, upgraded: crate::service::Upgraded) -> Pin<Box<dyn Future<Output = ()>>> {
        Box::pin(async move {
            drop(upgraded);
        })
    }
}

/// Whether this platform load-balances accepts across `SO_REUSEPORT` sockets.
fn reuse_port_supported() -> bool {
    cfg!(all(
        unix,
        not(target_os = "solaris"),
        not(target_os = "illumos")
    ))
}

/// Bind one listener.
fn bind_one(
    addr: SocketAddr,
    tcp: &TcpConfig,
    reuse_port: bool,
) -> io::Result<std::net::TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;

    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(all(unix, not(target_os = "solaris"), not(target_os = "illumos"))))]
    let _ = reuse_port;

    // Nagle is disabled on each accepted stream in `worker_loop`, which is where
    // it actually governs response latency.
    // Non-blocking here, where a failure is a `bind` error naming its cause. A
    // listener that stayed blocking would park its worker in `accept()` past
    // any shutdown signal, and on the shared path it is the only one there is.
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(tcp.backlog)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, Response};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn loopback() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    }

    fn test_config(workers: usize) -> Config {
        // Short deadlines so a test that ends on a timeout finishes in
        // milliseconds rather than waiting out the production default.
        let limits = Limits {
            idle_timeout: Duration::from_millis(300),
            header_timeout: Duration::from_millis(300),
            ..Default::default()
        };
        Config::new(loopback())
            .workers(workers)
            .limits(limits)
            // Pinning is pointless in a test and fails inside some containers.
            .pin_cores(false)
    }

    async fn hello(_req: Request) -> Response {
        Response::text("hi")
    }

    /// Answers with the name of the worker thread that served it.
    async fn worker_name(_req: Request) -> Response {
        let mut r = Response::new(200);
        r.body = crate::ResponseBody::Full(Bytes::from(
            std::thread::current().name().unwrap_or("?").to_owned(),
        ));
        r
    }

    /// Send one request over a fresh connection and return the response bytes.
    async fn request(addr: SocketAddr, raw: &[u8]) -> io::Result<String> {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(raw).await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

    /// Run `body` against a live server, then shut it down.
    fn with_server<Fut, T>(
        workers: usize,
        body: impl FnOnce(SocketAddr) -> Fut + Send + 'static,
    ) -> T
    where
        Fut: std::future::Future<Output = T>,
        T: Send + 'static,
    {
        let server = Server::bind(test_config(workers)).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();

        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let out = rt.block_on(body(addr));
            handle.shutdown();
            out
        });

        server.serve(|| hello).expect("serve");
        client.join().expect("client thread")
    }

    #[test]
    fn binds_and_serves_on_an_ephemeral_port() {
        let out = with_server(1, |addr| async move {
            assert_ne!(addr.port(), 0, "port 0 must resolve to a real port");
            request(addr, GET).await.unwrap()
        });
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
        assert!(out.ends_with("hi"), "{out}");
    }

    #[test]
    fn serves_concurrent_connections() {
        let results = with_server(2, |addr| async move {
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..64 {
                set.spawn(async move { request(addr, GET).await });
            }
            let mut ok = 0;
            while let Some(r) = set.join_next().await {
                if r.unwrap().unwrap().starts_with("HTTP/1.1 200 OK") {
                    ok += 1;
                }
            }
            ok
        });
        assert_eq!(results, 64);
    }

    #[test]
    fn serves_across_multiple_workers() {
        let results = with_server(4, |addr| async move {
            let mut ok = 0;
            for _ in 0..40 {
                if request(addr, GET)
                    .await
                    .unwrap()
                    .starts_with("HTTP/1.1 200 OK")
                {
                    ok += 1;
                }
            }
            ok
        });
        assert_eq!(results, 40);
    }

    #[test]
    fn single_worker_config_works() {
        let out = with_server(1, |addr| async move { request(addr, GET).await.unwrap() });
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    }

    #[test]
    fn shutdown_stops_accepting() {
        let server = Server::bind(test_config(1)).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();

        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            // One good request proves the server is up.
            let first = rt.block_on(request(addr, GET));
            assert!(first.unwrap().starts_with("HTTP/1.1 200 OK"));

            handle.shutdown();
            assert!(handle.is_shutting_down());
            // Idempotent.
            handle.shutdown();

            // After shutdown, connections stop being served. Whether the OS
            // refuses the connect or accepts it into a closed backlog is
            // platform-dependent, so assert on the absence of a response rather
            // than on a specific errno.
            std::thread::sleep(Duration::from_millis(300));
            rt.block_on(async {
                match tokio::time::timeout(Duration::from_millis(500), request(addr, GET)).await {
                    Err(_) => true,
                    Ok(Err(_)) => true,
                    Ok(Ok(body)) => body.is_empty(),
                }
            })
        });

        server.serve(|| hello).expect("serve");
        assert!(
            client.join().unwrap(),
            "no request may be served after shutdown"
        );
    }

    /// A worker at `Limits::max_connections` leaves the next connection in
    /// the backlog until one of its open connections closes.
    #[test]
    fn connection_cap_defers_accepts_until_a_slot_frees() {
        let limits = Limits {
            idle_timeout: Duration::from_secs(5),
            header_timeout: Duration::from_secs(5),
            max_connections: 1,
            ..Default::default()
        };
        let cfg = Config::new(loopback())
            .workers(1)
            .limits(limits)
            .pin_cores(false);
        let server = Server::bind(cfg).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();

        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let out = rt.block_on(async move {
                // Hold the only slot with an unfinished head.
                let mut holder = tokio::net::TcpStream::connect(addr).await.unwrap();
                holder.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
                second.write_all(GET).await.unwrap();
                let mut buf = [0u8; 64];
                let blocked =
                    tokio::time::timeout(Duration::from_millis(300), second.read(&mut buf))
                        .await
                        .is_err();

                drop(holder);
                let mut out = Vec::new();
                tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut out))
                    .await
                    .expect("served once the slot frees")
                    .unwrap();
                (blocked, String::from_utf8_lossy(&out).into_owned())
            });
            handle.shutdown();
            out
        });

        server.serve(|| hello).expect("serve");
        let (blocked, out) = client.join().unwrap();
        assert!(blocked, "the second connection must wait while at the cap");
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    }

    /// A shutdown signalled before `serve` runs must still be honoured.
    ///
    /// `watch::Sender::subscribe` marks the sender's *current* value as already
    /// seen, so a receiver created after the signal never observes a
    /// transition. A loop that waited only on `changed()` would accept forever
    /// on a server the caller had already stopped, and `serve` would never
    /// return.
    #[test]
    fn shutdown_before_serve_returns_immediately() {
        let server = Server::bind(test_config(2)).expect("bind");
        let handle = server.handle();

        handle.shutdown();
        assert!(handle.is_shutting_down());

        // The failure mode is a hang, so the assertion is that this returns at
        // all. A watchdog thread turns a regression into a failure rather than
        // a suite that never finishes.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            server.serve(|| hello).expect("serve");
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "serve must return when shutdown was signalled before it started"
        );
    }

    /// A shutdown signalled after the server has been serving traffic must stop
    /// every worker, not merely the one the last request landed on.
    ///
    /// This is the easy half of the property: by the time eight requests have
    /// been answered, every worker has long since subscribed, so no receiver
    /// can miss the transition. The startup race is the hard half and has its
    /// own test below.
    #[test]
    fn shutdown_after_serving_traffic_stops_every_worker() {
        let server = Server::bind(test_config(4)).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();

        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            // Enough requests that every worker has almost certainly accepted
            // at least one, so none is merely idle when the signal lands. Each
            // response is checked: a discarded result would let eight refused
            // connections stand in for eight served requests, and the premise
            // that the workers were busy would be asserted nowhere.
            let mut served = 0;
            for _ in 0..8 {
                if rt
                    .block_on(request(addr, GET))
                    .is_ok_and(|r| r.starts_with("HTTP/1.1 200 OK"))
                {
                    served += 1;
                }
            }
            handle.shutdown();
            served
        });

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            server.serve(|| hello).expect("serve");
            let _ = tx.send(());
        });
        let served = client.join().expect("client thread");
        assert_eq!(
            served, 8,
            "every request before the signal must have been answered, or the \
             workers were never busy and the shutdown proves nothing"
        );
        assert!(
            rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "serve must return once every worker has stopped; a worker that \
             missed the signal keeps accepting and join blocks forever"
        );
    }

    /// With one listening socket shared by the workers (`reuse_port` turned off,
    /// or no `SO_REUSEPORT` on Windows, Solaris and illumos), a shutdown after
    /// traffic must still stop every one of them. Windows runs this on the
    /// single-acceptor path, Unix on cloned listeners.
    ///
    /// Each worker used to accept on its own `try_clone` of that socket.
    /// Observed on Windows: with many clones racing for incoming connections, a
    /// worker can end up inside a *blocking* `accept()`. It never returns to
    /// its runtime, never sees the signal, never serves the connections handed
    /// to it, and `serve` blocks in `join` for good. Many workers and many
    /// connections make that near certain there. On Linux the clones share one
    /// file description, so the old code passes this too; the test guards the
    /// shared-listener path in general, and the handoff assertion (single
    /// acceptor only) keeps it from quietly serving everything itself.
    #[test]
    fn shutdown_after_traffic_on_a_shared_listener_stops_every_worker() {
        let mut cfg = test_config(16);
        cfg.tcp.reuse_port = false;
        let server = Server::bind(cfg).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(server.serve(|| worker_name));
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Bounded: a connection handed to a stuck worker is never answered,
        // and an unbounded wait would hang the suite instead of failing it.
        let (served, per_worker) = rt.block_on(async {
            let mut ok = 0;
            let mut per_worker = std::collections::BTreeMap::new();
            for _ in 0..10 {
                let mut set = tokio::task::JoinSet::new();
                for _ in 0..100 {
                    set.spawn(async move {
                        tokio::time::timeout(Duration::from_secs(5), request(addr, GET)).await
                    });
                }
                while let Some(r) = set.join_next().await {
                    if let Ok(Ok(r)) = r.unwrap()
                        && r.starts_with("HTTP/1.1 200 OK")
                    {
                        ok += 1;
                        let worker = r.rsplit("\r\n\r\n").next().unwrap_or("?").to_owned();
                        *per_worker.entry(worker).or_insert(0usize) += 1;
                    }
                }
            }
            (ok, per_worker)
        });
        assert_eq!(
            served, 1000,
            "every request before the signal must be answered"
        );
        // On the single-acceptor path the handoff is the fix, so it must be
        // observable: were worker 0 to serve everything itself, every other
        // assertion here would still pass. Concurrent connections beyond
        // `HANDOFF_MARGIN` can only reach the other workers through the balance
        // channels. Where the workers accept on clones instead, the kernel
        // decides who gets what and nothing is promised about the spread.
        if !reuse_port_supported() {
            assert_eq!(
                per_worker.len(),
                16,
                "worker 0 must hand connections to every other worker: {per_worker:?}"
            );
        }

        handle.shutdown();
        let result = rx.recv_timeout(Duration::from_secs(2)).expect(
            "serve must return within 2s of shutdown; a worker that never saw \
             the signal is still blocked in accept",
        );
        result.expect("a deliberate shutdown is a clean exit");
    }

    /// A panic in the one worker that accepts on a shared listener must stop
    /// the server, not leave it up and deaf.
    ///
    /// Panics in a handler are caught by tokio and never reach the worker
    /// thread, so the panic is injected where it can: in the service factory,
    /// which runs on the worker's own thread once the worker has registered its
    /// listener. Worker 0 then drops the only listener while the other workers
    /// stay alive, so without a stop signal `serve` blocks in `join` for good
    /// with nothing accepting.
    #[test]
    #[cfg_attr(
        all(unix, not(target_os = "solaris"), not(target_os = "illumos")),
        ignore = "the single acceptor only runs where SO_REUSEPORT is unsupported"
    )]
    fn a_panic_in_the_accepting_worker_stops_a_shared_listener_server() {
        let mut cfg = test_config(4);
        cfg.tcp.reuse_port = false;
        let server = Server::bind(cfg).expect("bind");

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(server.serve(|| {
                if std::thread::current().name() == Some("h1-0") {
                    panic!("injected accept-worker panic");
                }
                hello
            }));
        });

        let result = rx.recv_timeout(Duration::from_secs(5)).expect(
            "serve must return after the accepting worker dies; the other \
             workers have nothing to serve and nothing feeding them",
        );
        let err = result.expect_err("a dead acceptor is not a clean exit");
        let msg = err.to_string();
        assert!(
            msg.contains("h1-0") && msg.contains("injected accept-worker panic"),
            "the error must name the worker and the panic: {msg}"
        );
    }

    /// Config for the graceful-shutdown tests: deadlines long enough that none
    /// of them can be what ends a connection.
    fn graceful_config(reuse_port: bool, grace: Duration) -> Config {
        let mut cfg = test_config(2).limits(Limits {
            idle_timeout: Duration::from_secs(60),
            header_timeout: Duration::from_secs(60),
            ..Default::default()
        });
        cfg.tcp.reuse_port = reuse_port;
        cfg.shutdown_grace = grace;
        cfg
    }

    /// Run `serve` on its own thread. The receiver yields its result and the
    /// instant it returned.
    fn serve_in_background<F, S>(
        server: Server,
        make: F,
    ) -> std::sync::mpsc::Receiver<(io::Result<()>, std::time::Instant)>
    where
        F: Fn() -> S + Send + Clone + 'static,
        S: H1Service + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = server.serve(make);
            let _ = tx.send((result, std::time::Instant::now()));
        });
        rx
    }

    fn current_thread_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// Read from `s` until what has arrived ends with `suffix`.
    async fn read_until_suffix(s: &mut tokio::net::TcpStream, suffix: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 512];
        while !out.ends_with(suffix) {
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk))
                .await
                .expect("the response must arrive")
                .expect("read");
            assert_ne!(n, 0, "closed before the response ended: {out:?}");
            out.extend_from_slice(&chunk[..n]);
        }
        out
    }

    const KEEP_ALIVE_GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    /// One idle keep-alive connection, then shutdown: how long `serve` takes to
    /// return, and whether the server closed the connection.
    fn idle_keep_alive_shutdown(reuse_port: bool) -> Duration {
        let server =
            Server::bind(graceful_config(reuse_port, Duration::from_secs(10))).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, || hello);

        let rt = current_thread_rt();
        let signalled = rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(KEEP_ALIVE_GET).await.unwrap();
            // The response is in: the connection is now idle between requests.
            let out = read_until_suffix(&mut s, b"hi").await;
            assert!(out.starts_with(b"HTTP/1.1 200 OK"));
            let signalled = std::time::Instant::now();
            handle.shutdown();
            let mut buf = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(15), s.read(&mut buf))
                .await
                .expect("an idle connection must be closed when shutdown begins")
                // A reset is a close too.
                .unwrap_or(0);
            assert_eq!(n, 0, "nothing more is owed on an idle connection");
            signalled
        });
        let (result, returned) = done
            .recv_timeout(Duration::from_secs(15))
            .expect("serve must return");
        result.expect("a deliberate shutdown is a clean exit");
        returned.duration_since(signalled)
    }

    /// Graceful shutdown closes connections that are idle between requests at
    /// once. The grace period is a cap for requests in flight, not a wait for
    /// keep-alive clients to leave: with one idle connection open `serve` used
    /// to take the whole grace (10 s).
    #[test]
    fn shutdown_closes_an_idle_keep_alive_connection_at_once() {
        let took = idle_keep_alive_shutdown(true);
        eprintln!("idle keep-alive shutdown took {took:?}");
        assert!(took < Duration::from_secs(1), "took {took:?}");
    }

    /// The same, on the shared-listener path, where the connection may live on
    /// a worker other than the one that accepted it.
    #[test]
    fn shutdown_closes_an_idle_keep_alive_connection_at_once_on_a_shared_listener() {
        let took = idle_keep_alive_shutdown(false);
        eprintln!("idle keep-alive shutdown (shared listener) took {took:?}");
        assert!(took < Duration::from_secs(1), "took {took:?}");
    }

    /// Connections must not hold the server's shared shutdown channel.
    ///
    /// Every clone of a `watch::Receiver` reads one `RwLock` and waits on one
    /// `Notify` mutex that all cores share, so a receiver per connection puts a
    /// shared cache line on the per-response path. Only the workers may hold
    /// one; each connection reads a worker-local flag instead.
    #[test]
    fn open_connections_do_not_hold_the_shared_shutdown_receiver() {
        let server = Server::bind(graceful_config(true, Duration::from_secs(10))).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, || hello);

        let rt = current_thread_rt();
        rt.block_on(async {
            // Let both workers subscribe, then count the baseline.
            let mut baseline = handle.tx.receiver_count();
            let until = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let now = handle.tx.receiver_count();
                if now == baseline {
                    break;
                }
                baseline = now;
            }

            let mut open = Vec::new();
            for _ in 0..16 {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                s.write_all(KEEP_ALIVE_GET).await.unwrap();
                let out = read_until_suffix(&mut s, b"hi").await;
                assert!(out.starts_with(b"HTTP/1.1 200 OK"));
                open.push(s);
            }
            assert_eq!(
                handle.tx.receiver_count(),
                baseline,
                "16 open keep-alive connections must not each hold a receiver"
            );
            handle.shutdown();
        });
        let (result, _) = done.recv_timeout(Duration::from_secs(15)).expect("serve");
        result.expect("a deliberate shutdown is a clean exit");
    }

    /// A connection that has sent no byte yet is not in flight.
    ///
    /// Under `detect_h2c` the server reads up to 24 bytes before it knows what
    /// protocol the peer speaks. A peer that connects and says nothing used to
    /// hold that read, and so the shutdown, for the whole grace period.
    #[test]
    fn shutdown_closes_a_silent_connection_waiting_for_the_h2c_preface() {
        let grace = Duration::from_secs(3);
        let server = Server::bind(graceful_config(true, grace).detect_h2c(true)).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, || hello);

        let rt = current_thread_rt();
        let (_conn, signalled) = rt.block_on(async {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            // Let a worker accept it and start waiting on the preface.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let signalled = std::time::Instant::now();
            handle.shutdown();
            (s, signalled)
        });
        let (result, returned) = done
            .recv_timeout(Duration::from_secs(10))
            .expect("serve must return");
        result.expect("a deliberate shutdown is a clean exit");
        let took = returned.duration_since(signalled);
        eprintln!("silent h2c connection shutdown took {took:?}");
        assert!(took < Duration::from_secs(1), "took {took:?}");
    }

    /// Once the first byte of the preface has arrived the connection is in
    /// flight, shutdown or not: it is classified and served.
    #[test]
    fn a_request_whose_first_bytes_arrived_before_shutdown_is_still_served_under_h2c() {
        let server = Server::bind(graceful_config(true, Duration::from_secs(5)).detect_h2c(true))
            .expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, || hello);

        let rt = current_thread_rt();
        rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            // Shorter than the 24-byte preface, so the server is still
            // deciding when the signal lands.
            s.write_all(b"GET / HT").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            handle.shutdown();
            tokio::time::sleep(Duration::from_millis(200)).await;
            s.write_all(b"TP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
                .await
                .expect("the server must answer and close")
                .expect("read");
            let out = String::from_utf8_lossy(&out).to_ascii_lowercase();
            assert!(out.starts_with("http/1.1 200 ok"), "{out}");
            assert!(out.contains("connection: close\r\n"), "{out}");
        });
        let (result, _) = done.recv_timeout(Duration::from_secs(10)).expect("serve");
        result.expect("a deliberate shutdown is a clean exit");
    }

    /// A partly received request head counts as in flight: the connection is
    /// held until the grace ends, then closed without a response. This pins the
    /// behavior `Config::shutdown_grace` documents.
    #[test]
    fn a_partial_request_head_is_held_until_the_grace_then_closed_unanswered() {
        let grace = Duration::from_millis(600);
        let server = Server::bind(graceful_config(true, grace)).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, || hello);

        let rt = current_thread_rt();
        let (out, signalled, closed) = rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let signalled = std::time::Instant::now();
            handle.shutdown();
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
                .await
                .expect("the connection must be closed when the grace ends")
                .unwrap_or(0);
            (out, signalled, std::time::Instant::now())
        });
        let (result, _) = done.recv_timeout(Duration::from_secs(10)).expect("serve");
        result.expect("a deliberate shutdown is a clean exit");
        assert!(out.is_empty(), "no response is owed: {out:?}");
        let held = closed.duration_since(signalled);
        assert!(held >= grace - Duration::from_millis(50), "held {held:?}");
        assert!(held < grace + Duration::from_secs(2), "held {held:?}");
    }

    /// A handler that blocks until released, and a signal that it has started.
    fn gated_service(
        started: &Arc<tokio::sync::Notify>,
        release: &Arc<tokio::sync::Notify>,
    ) -> impl Fn() -> Gated + Send + Clone + 'static {
        let (started, release) = (started.clone(), release.clone());
        move || Gated {
            started: started.clone(),
            release: release.clone(),
        }
    }

    struct Gated {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl H1Service for Gated {
        type Future = Pin<Box<dyn Future<Output = Response>>>;

        fn call(&self, _req: Request) -> Self::Future {
            let (started, release) = (self.started.clone(), self.release.clone());
            Box::pin(async move {
                started.notify_one();
                release.notified().await;
                Response::text("hi")
            })
        }
    }

    /// A request in flight when shutdown begins finishes, is answered with
    /// `Connection: close`, and the server stops right after instead of
    /// waiting for the keep-alive connection to be reused.
    #[test]
    fn shutdown_lets_an_in_flight_request_finish_and_closes_after_it() {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        // One worker, so the idle connection below lives on the same worker as
        // the one in flight.
        let cfg = graceful_config(true, Duration::from_secs(10)).workers(1);
        let server = Server::bind(cfg).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, gated_service(&started, &release));

        let rt = current_thread_rt();
        let finished = rt.block_on(async {
            // Connected, but no request: idle, and closed once the worker has
            // seen the signal.
            let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(KEEP_ALIVE_GET).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), started.notified())
                .await
                .expect("the handler must start");
            handle.shutdown();
            // The signal reaches a connection through its worker. A response
            // finished before the worker has seen it is written without
            // `Connection: close` (the connection still closes, as idle, right
            // after), so release the handler only once the worker has seen it:
            // the idle connection closing is that proof.
            let mut buf = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(5), idle.read(&mut buf))
                .await
                .expect("the idle connection must close at shutdown")
                .unwrap_or(0);
            assert_eq!(n, 0);
            assert!(
                done.try_recv().is_err(),
                "serve must wait for the request in flight"
            );
            release.notify_one();
            // Ends at EOF: the server closes after this response.
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
                .await
                .expect("the server must close after the in-flight response")
                .expect("read");
            let out = String::from_utf8_lossy(&out).to_ascii_lowercase();
            assert!(out.starts_with("http/1.1 200 ok"), "{out}");
            assert!(out.contains("connection: close\r\n"), "{out}");
            assert!(out.ends_with("hi"), "{out}");
            std::time::Instant::now()
        });
        let (result, returned) = done
            .recv_timeout(Duration::from_secs(5))
            .expect("serve must return once the request has been answered");
        result.expect("a deliberate shutdown is a clean exit");
        assert!(
            returned.saturating_duration_since(finished) < Duration::from_secs(1),
            "serve lingered after the last connection closed"
        );
    }

    /// The grace period still bounds a request that never finishes.
    #[test]
    fn shutdown_grace_still_bounds_a_request_that_never_finishes() {
        let grace = Duration::from_millis(500);
        let started = Arc::new(tokio::sync::Notify::new());
        // Never notified: the handler stays pending until it is dropped.
        let release = Arc::new(tokio::sync::Notify::new());
        let server = Server::bind(graceful_config(true, grace)).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let done = serve_in_background(server, gated_service(&started, &release));

        let rt = current_thread_rt();
        let (_conn, signalled) = rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(KEEP_ALIVE_GET).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), started.notified())
                .await
                .expect("the handler must start");
            let signalled = std::time::Instant::now();
            handle.shutdown();
            (s, signalled)
        });
        let (result, returned) = done
            .recv_timeout(Duration::from_secs(10))
            .expect("the grace period must bound the drain");
        result.expect("a deliberate shutdown is a clean exit");
        let took = returned.duration_since(signalled);
        assert!(took >= grace, "returned before the grace elapsed: {took:?}");
        assert!(took < grace + Duration::from_secs(2), "took {took:?}");
    }

    /// Fires a shutdown from inside `serve`'s own spawn loop.
    ///
    /// `serve_with` clones the service factory once per worker, before that
    /// worker is spawned and before its receiver is taken. A factory whose
    /// `Clone` signals therefore places the shutdown at an exactly known point
    /// in that loop — after `n - 1` workers exist and before the `n`th does —
    /// without a single line of it living in the server. That is the whole
    /// window the startup race occupies, and this is the only way to reach it
    /// from outside: it is a few hundred microseconds wide, it is not
    /// observable, and a sleep raced against it samples it on one machine and
    /// misses it on the next.
    ///
    /// It is a `Clone` impl rather than a `Fn` impl because the `Fn` traits
    /// cannot be implemented on stable; the closure below captures one of these
    /// and inherits its `Clone`.
    struct SignalOnNthClone {
        clones: Arc<AtomicUsize>,
        at: usize,
        handle: ServerHandle,
    }

    impl Clone for SignalOnNthClone {
        fn clone(&self) -> Self {
            if self.clones.fetch_add(1, Ordering::SeqCst) + 1 == self.at {
                self.handle.shutdown();
            }
            Self {
                clones: self.clones.clone(),
                at: self.at,
                handle: self.handle.clone(),
            }
        }
    }

    /// Every worker must observe a shutdown, not just the ones that happened to
    /// subscribe before it landed.
    ///
    /// With the subscription taken inside the spawn loop, a signal arriving
    /// midway stopped the workers already subscribed and left the rest
    /// accepting, so `serve` blocked in `join` while `is_shutting_down()`
    /// reported true. `watch::Sender::subscribe` marks the sender's *current*
    /// value as already seen, so a receiver created after the signal never
    /// observes a transition — and a loop waiting only on `changed()` would
    /// wait forever.
    ///
    /// A shutdown sent after the server is up cannot reach that window: by then
    /// every receiver exists and every one of them sees the transition. So this
    /// signals from inside the spawn loop, through the factory's `Clone`, at
    /// each of the eight positions in turn. Every position is hit exactly, on
    /// every run, on every machine — where the sleep-and-hope version this
    /// replaces sampled the window on roughly four runs in five and reported
    /// nothing on the fifth.
    ///
    /// Both halves of the current defence are covered by this. The pre-loop
    /// `subscribe` gives every worker a receiver that has not yet seen the
    /// signal, and the accept loop re-reads the flag before its first accept
    /// even if it has; either one alone is enough to pass, which is deliberate
    /// belt-and-braces, and removing both fails here at `at = 1`.
    ///
    /// The failure mode is a hang, not a wrong answer, so every pass is bounded
    /// by a watchdog on the channel `serve` reports through.
    #[test]
    fn shutdown_during_worker_startup_stops_every_worker() {
        const WORKERS: usize = 8;

        // `at = 1` signals before any worker has been spawned but after `serve`
        // has begun and the listeners are bound — the degenerate end, and still
        // distinct from `shutdown_before_serve_returns_immediately`, which
        // signals before `serve` is entered at all. `at = WORKERS` signals with
        // seven workers already accepting and one still to come, which is the
        // shape the original bug took.
        for at in 1..=WORKERS {
            let server = Server::bind(test_config(WORKERS)).expect("bind");
            let handle = server.handle();

            let signal = SignalOnNthClone {
                clones: Arc::new(AtomicUsize::new(0)),
                at,
                handle,
            };
            let clones = signal.clones.clone();

            let (tx, rx) = std::sync::mpsc::channel();
            let serving = std::thread::spawn(move || {
                // The factory is the closure; `signal` is captured by value, so
                // `serve`'s per-worker `make.clone()` clones it too.
                server
                    .serve(move || {
                        let _ = &signal;
                        hello
                    })
                    .expect("serve");
                let _ = tx.send(());
            });

            // Generous rather than tight: the assertion is that `serve` returns
            // at all. A bound close to the real duration would turn a loaded CI
            // box into a failure, which is the one thing a shutdown test must
            // not do.
            assert!(
                rx.recv_timeout(Duration::from_secs(10)).is_ok(),
                "signalled from inside the spawn loop, before worker {at} of \
                 {WORKERS}: serve must return once every worker has stopped. A \
                 worker whose receiver was created after the signal never sees \
                 a transition, so it accepts forever and join blocks on it"
            );
            serving.join().expect("serve thread");
            // The signal is only in the right place if the factory really was
            // cloned once per worker before its worker started. If `serve` ever
            // stops doing that, this test would go on passing while signalling
            // nowhere near the window it is named for.
            assert_eq!(
                clones.load(Ordering::SeqCst),
                WORKERS,
                "the factory must be cloned once per worker, or the shutdown \
                 above was not fired from inside the spawn loop and this test \
                 is asserting nothing"
            );
        }
    }

    /// The whole point of the split: a peer that can make `accept` fail must
    /// not be able to make the worker pause.
    #[test]
    fn transient_accept_errors_do_not_back_off() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Interrupted,
            io::ErrorKind::TimedOut,
        ] {
            assert!(
                !accept_backoff_warranted(&io::Error::from(kind)),
                "{kind:?} is per-connection; pausing for it hands an attacker a \
                 throttle on the whole worker"
            );
        }
        if let Some(eproto) = EPROTO {
            assert!(
                !accept_backoff_warranted(&io::Error::from_raw_os_error(eproto)),
                "EPROTO is per-connection too, and no ErrorKind names it"
            );
        }
    }

    /// Resource exhaustion is what the pause exists for, and an error nobody
    /// classified must land on the safe side of the split.
    #[test]
    fn resource_and_unknown_accept_errors_back_off() {
        assert!(accept_backoff_warranted(&io::Error::from(
            io::ErrorKind::OutOfMemory
        )));
        // EMFILE and ENFILE: Rust maps no distinct kind to either, so they
        // arrive as raw errnos and must fall through to the backoff arm.
        #[cfg(unix)]
        for errno in [24, 23] {
            let e = io::Error::from_raw_os_error(errno);
            assert!(accept_backoff_warranted(&e));
        }
        assert!(accept_backoff_warranted(&io::Error::other("something new")));
    }

    #[test]
    fn config_defaults_are_sane() {
        let c = Config::new(loopback());
        assert!(c.workers >= 1);
        assert!(c.tcp.nodelay);
        assert!(c.tcp.reuse_port);
        assert_eq!(c.tick, Duration::from_millis(100));
        assert_eq!(c.shutdown_grace, Duration::from_secs(10));
        assert_eq!(Config::new(loopback()).workers(0).workers, 1, "never zero");
    }

    #[test]
    fn limits_clamps_max_headers_to_the_parser_ceiling() {
        let c = Config::new(loopback()).limits(Limits {
            max_headers: 200,
            ..Default::default()
        });
        assert_eq!(c.limits.max_headers, crate::limits::MAX_HEADERS_CEILING);
        assert_eq!(crate::limits::MAX_HEADERS_CEILING, 128);
    }

    #[test]
    fn bind_reports_the_resolved_port() {
        let s = Server::bind(test_config(3)).expect("bind");
        let addr = s.local_addr();
        assert_ne!(addr.port(), 0);
        // Every per-worker listener must share the one resolved port, or three
        // workers would be listening on three different ports.
        if let Listeners::PerWorker(v) = &s.listeners {
            for l in v {
                assert_eq!(l.local_addr().unwrap().port(), addr.port());
            }
        }
    }

    /// The preface sniff has one deadline for all of it. A peer that keeps
    /// sending matching bytes just inside a per-read timeout must still be cut
    /// off once `header_timeout` has passed in total.
    #[tokio::test]
    async fn a_dribbled_preface_is_bounded_by_one_header_timeout() {
        let listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dribble = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            for b in crate::tls::H2C_PREFACE {
                if c.write_all(&[*b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        });
        let (stream, _) = listener.accept().await.unwrap();
        let cfg = Config::new(loopback()).limits(Limits {
            header_timeout: Duration::from_millis(200),
            ..Default::default()
        });
        let started = std::time::Instant::now();
        let got = peek_preface(stream, &cfg, &LocalShutdown::new()).await;
        assert!(
            got.is_none(),
            "an undecided preface past the deadline is dropped"
        );
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "took {:?}: the deadline was re-armed per read",
            started.elapsed()
        );
        dribble.abort();
    }

    /// Connections spread by load, not by `SO_REUSEPORT`'s address hash:
    /// sixteen long-lived connections on four workers land within
    /// `HANDOFF_MARGIN` of four apiece.
    #[test]
    fn long_lived_connections_spread_evenly_across_workers() {
        let cfg = test_config(4).limits(Limits {
            idle_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            ..Default::default()
        });
        let server = Server::bind(cfg).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();

        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let workers = rt.block_on(async move {
                // Each stays open until the end, so every one counts against
                // its worker while the next is placed.
                let mut open = Vec::new();
                let mut workers = Vec::new();
                for _ in 0..16 {
                    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                        .await
                        .unwrap();
                    let mut buf = vec![0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap();
                    let reply = String::from_utf8_lossy(&buf[..n]).into_owned();
                    workers.push(reply.rsplit("\r\n\r\n").next().unwrap().to_owned());
                    open.push(s);
                }
                workers
            });
            handle.shutdown();
            workers
        });

        server
            .serve(|| {
                |_req: Request| async {
                    let mut r = Response::new(200);
                    r.body = crate::ResponseBody::Full(Bytes::from(
                        std::thread::current().name().unwrap_or("?").to_owned(),
                    ));
                    r
                }
            })
            .expect("serve");
        let workers = client.join().expect("client thread");

        let mut per_worker = std::collections::BTreeMap::new();
        for w in &workers {
            *per_worker.entry(w.as_str()).or_insert(0) += 1;
        }
        // Within `HANDOFF_MARGIN` of perfectly even, and every worker used.
        assert_eq!(per_worker.len(), 4, "{per_worker:?}");
        let (min, max) = (
            per_worker.values().min().copied().unwrap_or(0),
            per_worker.values().max().copied().unwrap_or(0),
        );
        assert!(max - min <= HANDOFF_MARGIN, "{per_worker:?}");
    }

    #[test]
    fn pick_stays_local_within_the_margin_and_hands_off_beyond_it() {
        let (b, _inboxes) = Balance::new(3, 100);
        let rng = std::cell::Cell::new(1);
        assert_eq!(b.pick(1, &rng), 1, "all equal: stay");
        b.open[1].0.store(1, Ordering::Relaxed);
        assert_eq!(b.pick(1, &rng), 1, "one more than the least: stay");
        b.open[1].0.store(2, Ordering::Relaxed);
        b.open[2].0.store(1, Ordering::Relaxed);
        assert_eq!(
            b.pick(1, &rng),
            0,
            "two more than the least: hand off to it"
        );
        b.retire(0);
        b.open[2].0.store(5, Ordering::Relaxed);
        assert_eq!(b.pick(2, &rng), 1, "a retired worker is never picked");
    }

    /// The cap holds under the pick: a worker at `cap` is never reserved,
    /// whoever is asking.
    #[test]
    fn place_never_exceeds_the_cap() {
        let (b, _inboxes) = Balance::new(3, 2);
        let rng = std::cell::Cell::new(1);
        let mut placed = Vec::new();
        for i in 0..6 {
            placed.push(b.place(i % 3, &rng).expect("room left"));
        }
        assert!(b.place(0, &rng).is_none(), "every worker is full");
        assert!((0..3).all(|w| b.count(w) == 2), "{placed:?}");
        b.release(1);
        assert_eq!(b.place(0, &rng), Some(1));
    }

    /// A handoff still queued when a worker shuts down is served within the
    /// grace window — from inside the worker's `LocalSet`, where its task can
    /// be spawned. A worker that has already been told to stop when it starts
    /// reaches that drain straight away.
    #[test]
    fn a_handoff_queued_at_shutdown_is_served() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let listener = std::net::TcpListener::bind(loopback()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (balance, mut inboxes) = Balance::new(1, 10);
        let balance = Arc::new(balance);
        let inbox = inboxes[0].take().unwrap();

        // A connected socket pair, the server side queued as a handoff.
        let side = std::net::TcpListener::bind(loopback()).unwrap();
        let mut client = std::net::TcpStream::connect(side.local_addr().unwrap()).unwrap();
        let (server_side, peer) = side.accept().unwrap();
        server_side.set_nonblocking(true).unwrap();
        assert!(balance.reserve(0));
        balance.inbox[0].send((server_side, peer)).unwrap();
        use std::io::{Read, Write};
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();

        let (_tx, rx) = watch::channel(true);
        let started = AtomicUsize::new(0);
        let cfg = test_config(1).limits(Limits {
            ..Default::default()
        });
        rt.block_on(worker_loop(
            Some(listener),
            || hello,
            || CloseH2,
            || CloseUpgrade,
            cfg,
            rx,
            Startup {
                worker: 0,
                started: &started,
                peers: Peers { balance, inbox },
            },
        ));

        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out:?}");
    }

    /// A slot released from another thread wakes the worker it belongs to,
    /// which may be parked at its cap waiting for exactly that.
    #[tokio::test]
    async fn a_release_from_another_thread_wakes_the_owning_worker() {
        let (b, _inboxes) = Balance::new(2, 1);
        let b = Arc::new(b);
        assert!(b.reserve(0));
        let waiting = b.clone();
        let parked = tokio::spawn(async move { waiting.freed[0].0.notified().await });
        let releaser = b.clone();
        std::thread::spawn(move || releaser.release(0))
            .join()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), parked)
            .await
            .expect("woken")
            .unwrap();
    }

    /// Past `PICK_SAMPLES + 1` workers, `pick` samples instead of scanning,
    /// and still finds a far less loaded worker.
    #[test]
    fn pick_samples_on_a_large_machine_and_still_finds_room() {
        let (b, _inboxes) = Balance::new(64, 1000);
        let rng = std::cell::Cell::new(7);
        for w in 0..64 {
            b.open[w].0.store(50, Ordering::Relaxed);
        }
        // Half the workers idle: three samples miss them all one time in 8.
        for w in (0..64).step_by(2) {
            b.open[w].0.store(0, Ordering::Relaxed);
        }
        let handed = (0..1000).filter(|_| b.pick(1, &rng) != 1).count();
        assert!(handed > 800, "{handed} of 1000");
    }

    /// `Duration::MAX` switches the preface deadline off rather than
    /// overflowing it.
    #[tokio::test]
    async fn an_unbounded_header_timeout_does_not_overflow_the_preface_deadline() {
        let listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
            c
        });
        let (stream, _) = listener.accept().await.unwrap();
        let cfg = Config::new(loopback()).limits(Limits {
            header_timeout: Duration::MAX,
            ..Default::default()
        });
        let got = peek_preface(stream, &cfg, &LocalShutdown::new()).await;
        assert!(matches!(got, Some((_, _, Preface::Http1))));
        drop(client.await);
    }

    /// A worker at its own cap keeps accepting while another has room, and
    /// hands the connection over: with a cap of one per worker, two held-open
    /// connections are both served however the kernel hashes them.
    #[test]
    fn a_full_worker_hands_off_while_another_has_room() {
        let cfg = test_config(2).limits(Limits {
            idle_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            max_connections: 1,
            ..Default::default()
        });
        let server = Server::bind(cfg).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let served = rt.block_on(async move {
                let mut open = Vec::new();
                let mut served = 0;
                for _ in 0..2 {
                    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                        .await
                        .unwrap();
                    let mut buf = vec![0u8; 512];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await
                        && buf[..n].starts_with(b"HTTP/1.1 200")
                    {
                        served += 1;
                    }
                    open.push(s);
                }
                served
            });
            handle.shutdown();
            served
        });
        server.serve(|| hello).expect("serve");
        assert_eq!(client.join().unwrap(), 2);
    }

    /// With every worker at its cap, a new connection waits in the backlog —
    /// it is neither served nor closed — and is served once a slot frees. A
    /// worker that started accepting at its cap because another had room must
    /// not go on accepting and closing once that room is gone.
    #[test]
    fn a_full_server_queues_new_connections_instead_of_closing_them() {
        let cfg = test_config(2).limits(Limits {
            idle_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            max_connections: 1,
            ..Default::default()
        });
        let server = Server::bind(cfg).expect("bind");
        let addr = server.local_addr();
        let handle = server.handle();
        let client = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let outcome = rt.block_on(async move {
                let mut held = Vec::new();
                for _ in 0..2 {
                    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                        .await
                        .unwrap();
                    let mut buf = vec![0u8; 512];
                    let n = s.read(&mut buf).await.unwrap();
                    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
                    held.push(s);
                }
                // Long enough for any worker to have noticed it is full.
                tokio::time::sleep(FULL_RECHECK * 4).await;
                let mut extra = Vec::new();
                for _ in 0..4 {
                    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                    extra.push(s);
                }
                let mut buf = vec![0u8; 512];
                for s in &mut extra {
                    match tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await {
                        Err(_) => {}
                        Ok(r) => return format!("queued connection was answered or closed: {r:?}"),
                    }
                }
                // Free every slot; each queued connection is then served.
                drop(held);
                for s in &mut extra {
                    let mut out = Vec::new();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
                    if !out.starts_with(b"HTTP/1.1 200") {
                        return format!(
                            "not served once room freed: {:?}",
                            String::from_utf8_lossy(&out)
                        );
                    }
                }
                String::new()
            });
            handle.shutdown();
            outcome
        });
        server.serve(|| hello).expect("serve");
        let outcome = client.join().unwrap();
        assert!(outcome.is_empty(), "{outcome}");
    }
}

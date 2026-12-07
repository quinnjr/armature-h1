# Changelog — `armature-h1`

All notable changes to this crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.2] - 2026-12-04

### Changed

- Graceful shutdown no longer waits out `Config::shutdown_grace` for idle keep-alive connections. When shutdown begins, a connection waiting between requests closes at once, and one with a request in flight finishes it, sends the response with `Connection: close`, and closes. The grace is now only a cap for requests that do not finish. With one idle keep-alive client, `Server::serve` took the full 10 s grace to return after `shutdown()`; it now returns in under a millisecond. Applies to both the native and the `hyper-backend` paths. Connections read a worker-local shutdown flag; only the workers hold the shared shutdown channel, so no per-response read touches a cache line shared across cores.

### Documentation

- `Config::shutdown_grace` now states that a connection with a partly received request head counts as in flight: it is held until the grace ends and then closed without a response.

### Fixed

- Where `SO_REUSEPORT` is unsupported (Windows, Solaris, illumos), only worker 0 now accepts on the listener and the other workers serve the connections it hands them. Every worker used to accept on its own `try_clone` of the socket. On Windows a worker accepting on such a clone was observed to block inside `accept()` for good, even though the clone was set non-blocking; a std-only repro without tokio reproduces it (the exact cause is not established, possibly `WSADuplicateSocket` clones not sharing a non-blocking mode). That worker never saw `ServerHandle::shutdown`, `Server::serve` never returned, and the connections handed to it were never answered. Unix is unaffected: with `TcpConfig::reuse_port = false` each worker still accepts on its own clone of one shared listener.
- On that single-acceptor path, worker 0 is the only holder of the listener. If it panics or exits before shutdown, the server now stops and `Server::serve` returns an error naming the cause, instead of leaving the other workers running with nothing accepting.
- A connection that has sent no byte yet no longer holds shutdown for the whole `Config::shutdown_grace`: with `detect_h2c` it is closed while it waits for the HTTP/2 preface, and with TLS while it waits for the ClientHello. A connection that has sent a byte is in flight and is served as before. With one silent `detect_h2c` client, `Server::serve` took the full 3 s grace to return; it now returns in milliseconds.
- `Server::bind` now fails if it cannot set a listener non-blocking; the worker used to ignore that error. The server logs at `debug!` when it takes the single-acceptor path.

## [0.7.1] - 2026-12-04

### Fixed

- Chunked decoding: a chunk-size or trailer line of exactly the length bound is accepted however it is split across reads. When the CR arrived in one read and the LF in the next, the CR was counted as line content and the line rejected (`400`) as one byte too long, while the same bytes in one segment were accepted. Found by the `chunked` fuzz target's split-invariance check.

## [0.7.0] - 2026-12-04

### Security

- `hyper-backend`: a bare LF in the chunked trailer section is now refused with `400` + close, as on the native backend. The `hyper` floor is now 1.13, the first release that rejects it; hyper 1.11 and 1.12 discarded the rest of the section unread, so a request embedded after the bare LF was never seen. The divergence is gone from BACKENDS.md and `bare_lf_in_trailer_section_400_close` runs on both backends.

### Changed

- The `tls` feature now uses rustls's `aws-lc-rs` crypto provider instead of `ring` (rustls 0.23.48 deprecated `ring`: no post-quantum key exchange).
- Raised the MSRV to Rust 1.100 (`rust-version = "1.100"`); the CI MSRV job now checks on 1.100.0.

## [0.6.0] - 2026-10-29

### Security

- An empty `Host` beside an absolute-form or CONNECT target that names an authority is now refused with `400` (`FramingError::HostMismatch`) and a close, on both backends. It used to be accepted, so an application or proxy reading `Host` saw no host while `Head::authority()` returned the target's, e.g. `GET http://internal/` with `Host:`. An empty `Host` with an origin-form target is still accepted (RFC 9112 section 3.2).
- `Head::authority()` now documents that it returns the client's spelling: compare it case-insensitively, with the default port normalized.
- **Breaking for `hyper-backend` users:** the hyper backend now validates the request target the same way the native parser does: RFC 3986 characters only, and one of the four RFC 9112 forms. `http::Uri` had accepted `GET @evil.example:80`, `GET evil.example`, `GET *`, and in a path or query `\\`, `|`, `{`, `}`, `^`, `` ` ``, `"` and raw non-ASCII bytes, so `Head::path()` could come back without its leading `/`. All of these are now `400` + close, as they already were on the native backend. Browsers send `\\`, `|`, `{`, `}`, `^` and `` ` `` unencoded in a query string (`?filter=a|b`, `?q={%22id%22:1}`), so clients building such URLs must percent-encode them.
- **Breaking:** a `%` in a request target must start a complete percent-encoding, on both backends: `/a%zz`, `/a%` and `?q=100%` are now `400` + close. Decoders downstream of routing disagree on what such a target means. A client that builds a query without percent-encoding a literal `%` must now encode it as `%25`.
- A response header built as `HeaderId::Other` with a well-known name (`Other("Transfer-Encoding")`, `Other("content-length")`, `Other("connection")`) is now treated as that header by both backends. On the native backend it used to bypass the framing and persistence checks and go out verbatim next to the writer's own framing. `header::intern` remains the way to build a header name at runtime.
- `write::write_last_chunk` drops the framing, routing and authentication fields the request side already refuses in trailers (`Content-Length`, `Transfer-Encoding`, `Host`, `Connection`, `Expect`, `TE`, `Trailer`, `Upgrade`, `Cache-Control`, `Authorization`, `Set-Cookie`), under any spelling. This is the set `HeaderId::forbidden_in_trailers` names, not every field RFC 9110 section 6.5.1 says a recipient must not merge.
- With more than one `Expect` field, the last one now decides whether `100 Continue` is owed, and what `Body::continue_pending` reports, on both backends. That matches hyper's own head parser; the native backend and the hyper bridge's `continue_pending` used to read the first field.
- BACKENDS.md documents a further hyper divergence that cannot be shimmed: a bare LF straight after the last chunk opens a trailer section that hyper discards unread.

## [0.5.0] - 2026-10-29

### Performance

Measured against `axum` 0.8 (hyper `http1`) on identical in-process and
loopback harnesses. Userspace cost per keep-alive request is below axum's on
every case measured (GET: 30.3k → 11.3k instructions, axum 12.0k; pipelined:
11.4k → 8.7k, axum 9.1k), syscalls per request match it (4 → 2), and a
pipelined batch is served at roughly 4.5× the rate.

- The once-per-second `Date` reformat writes straight into its cache instead of
  through `httpdate::fmt_http_date`'s `String`, so the steady-state path is
  allocation-free across second boundaries too. This was also the source of an
  occasional `alloc_regression` failure.
- Reads fill the buffer's spare capacity through tokio's `read_buf` instead of
  zero-filling 8 KiB on every read poll, the `Pending` one included.
- `ConnDeadline` arms lazily: it records the deadline and touches the timer
  only to move it earlier, instead of re-registering it on every phase. This
  also removes two eventfd wakeup writes per request.
- The handler future is raced against the body deadline in place rather than
  moved through `select!`, and each head's terminator is found once instead
  of three times.
- A request body no longer carries two inline header arrays it almost never
  uses: chunked trailers are allocated on the first trailer field. A `Body`
  shrinks from about 2.5 KB to 168 bytes, and every move of a request with it.
- A keep-alive response whose successor is already buffered is held back, up
  to 32 KiB, so a pipelined batch goes out in one write. Nothing held back can
  wait on the peer or on a slow handler.
- Connections are balanced across workers by load. `SO_REUSEPORT` spreads
  them by address hash, which left one core as low as 45% busy with 16
  keep-alive connections on 4; a worker that accepts while holding at least
  two more connections than the least loaded one it finds now hands the
  socket over before serving it.

### Changed

- **Breaking:** `FramingError` is `#[non_exhaustive]` and gains `InvalidHost`,
  `InvalidAuthority`, `UnsupportedScheme` and `HostMismatch`.
- **Breaking:** `Limits` gains the public field `handler_timeout`, so a
  `Limits { .. }` literal that names every field without `..Default::default()`
  no longer compiles.
- `Head::path()` returns only the path component of an absolute-form target
  (`/` when empty). New `Head::authority()` and `Head::absolute_scheme()`.
- `Limits::body_timeout` bounds the body's arrival, not the handler: a handler
  runs unbounded once its body is read, or when there is none. A streamed
  response that is still reading the request body stays under it, and closes
  the connection if the peer stalls; one whose body was dropped unread does
  not.
- The `tls` feature requires `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382).
- `Limits::handler_timeout` (default `None`) bounds a handler's own runtime,
  answering `503` and closing.

### Fixed

- A `Host` that is malformed, or that disagrees with an absolute-form target's
  authority, is refused with `400`, as is a target with userinfo or a scheme
  other than `http`/`https`.
- Empty lines before a request line are ignored (RFC 9112 section 2.2), chunk
  sizes may carry any number of leading zeros, and chunk extensions are held to
  their grammar (bytes at or above `0x80` only inside a quoted value).

- `100 Continue` is no longer written inside a streamed response whose handler
  reads the body after its head goes out, no longer sent to HTTP/1.0 clients,
  and no longer counted as sent after a short write.
- A streamed body to an HTTP/1.0 client is close-delimited instead of chunked.
- The server states connection persistence itself: a handler `Connection`
  field naming `close` or `keep-alive` is not written, and a handler `close` is
  acted on.
- A `HEAD` response keeps the handler's `Content-Length` instead of having it
  rewritten to `0`.
- A handler status that cannot be final (outside 200–599, or a 1xx other than
  a requested 101) is sent as `500` and closes, under both backends.
- Trailers must have token names, no control bytes other than HTAB in values,
  and at most `Limits::max_headers` fields, as head fields must.
- The h2c preface sniff is bounded by one `header_timeout` in total rather
  than one per read.
- Error responses are written under `write_timeout` like every other write.

## [0.4.0] - 2026-10-17

### Security

- `BACKENDS.md` now documents that the `hyper-backend` serves a request carrying both `Content-Length` and `Transfer-Encoding: chunked` as chunked and then closes the connection, where the native backend refuses it with `400`; new conformance tests pin both behaviours (the existing test's body was also an invalid chunk, so it passed on hyper by accident).
- `Transfer-Encoding` and `Content-Length` are now parsed as bytes and trimmed of
  RFC 9110 optional whitespace (SP/HTAB) only. `str::trim` previously stripped
  Unicode whitespace, so `chunked\xC2\xA0` framed a body as chunked and
  `5\xC2\xA0` as five bytes while a proxy trimming only SP/HTAB disagreed — a
  request-smuggling vector. Any non-ASCII byte in either field is now rejected
  with 400. `Connection` tokens and the response-side `Transfer-Encoding` check
  use the same byte-level reading.
- Per-worker connection cap (see Added): a flood of idle connections can no
  longer exhaust a worker's memory and file descriptors.

### Added

- `HYPER_BACKEND`: whether the build uses the `hyper-backend` feature, so dependents can tell which backend's documented behaviour applies.
- `Limits::max_connections` (default `limits::DEFAULT_MAX_CONNECTIONS_PER_WORKER`,
  10 000): a per-worker cap on open connections. At the cap a worker stops
  accepting until one closes, leaving new connections in the listen backlog.
  **Breaking** for exhaustive `Limits { .. }` literals — add
  `..Limits::default()`.

### Changed

- Documented that no `Server` field is emitted unless `Config::server_name` is
  set (this was already the default; it is now pinned by a test).

### Fixed

- The `backend_differential` fuzz target compiles again against the
  six-argument `serve_connection`.

## [0.3.1] - 2026-09-15

### Security

- Require `rustls` 0.23.45 or later, which fixes RUSTSEC-2026-0285 (TLS 1.3 handshake messages accepted across encryption-level boundaries).

## [0.3.0] - 2026-08-04

### Added

- `Request::peer`: the address of the socket the request arrived on, stamped
  onto every request `Server` serves. Previously the accept loop discarded it,
  so a consumer had no trustworthy client identifier at all — every address in
  a header is set by the caller, so rate limiting, deduplication and audit
  logging keyed on one are keyed on a value the client chooses.
- `UpgradeConsumer`, `CloseUpgrade`, and `Server::serve_with`: a pluggable
  destination for a connection a handler upgrades with status 101, matching
  the existing `H2Fallback` hook for HTTP/2. Without it `Server` closed every
  upgraded connection, so a WebSocket handshake could be completed and then
  silently dropped; driving `Connection` directly was the only way to get the
  socket. `serve` and `serve_with_fallback` still close, via `CloseUpgrade`.
- `Connection::with_peer`, for a caller driving `Connection` itself.
- A worker-liveness check at startup. Each worker announces itself the moment
  its listener is registered, and `Server::serve_with` refuses to start unless
  every spawned worker has done so within five seconds — it signals shutdown,
  joins, and returns an `io::Error` naming how many of how many made it.
  Previously a worker that died between the spawn and its first accept did so
  in silence, and the join loop could not tell "never started" from "started
  and then stopped": twelve of sixteen workers could die at startup while
  `serve` blocked on the survivors forever, having logged the full worker count
  and nothing since.
- Diagnostics on three paths that previously produced no line at any level:
  - Worker startup. A runtime that will not build and a listener that will not
    register are each an `error!` naming the worker index, where both were bare
    `return`s. A worker thread that ends in a panic is counted and reported
    rather than discarded by `let _ = h.join()`, and `serve_with` now returns
    an `io::Error` when any did — returning `Ok` is what a supervisor reads as
    an intentional shutdown.
  - TLS handshakes. A handshake error and a handshake timeout were folded into
    one silent `return`, so an operator with a misordered certificate chain saw
    nothing anywhere. Both are now `debug!`, the timeout naming the limit it
    hit. `debug!` rather than `warn!` because any scanner can produce them at
    will.
  - Connection outcomes. `Server` discarded the `Err` arm of
    `serve_connection` entirely, so a write failure, a framing desync and a
    write timeout were indistinguishable from a client hanging up politely.
    Anything that is not `UnexpectedEof`/`ConnectionReset`/`BrokenPipe` is now
    a `debug!` naming the peer and the error, with `TimedOut` getting its own
    line as the diagnosis for a stalled reader.
- `CloseH2` is re-exported at the crate root. It was previously reachable only
  as `armature_h1::server::CloseH2`, unlike the `H2Fallback` trait it
  implements; `CloseUpgrade` is exported the same way.

### Changed

- **Breaking**: `Request` has a new public field, `peer`, so a struct-literal
  construction outside this crate needs it. `Request` is normally received
  from the crate rather than built.
- **Breaking**: `Upgraded` has a new public field, `peer`, carrying the same
  address to an upgrade consumer. A consumer owns the connection for the rest
  of its life and has no `Request` left to read the address off, so without
  this the address a WebSocket session is attributed to would again be one the
  client chose. `Upgraded` has all-public fields and is not
  `#[non_exhaustive]`, so this breaks struct-literal construction and
  exhaustive destructuring — and unlike `Request`, an `Upgraded` genuinely is
  built by hand outside this crate, by any test harness driving an
  `UpgradeConsumer`.
- **Breaking**: `serve_connection` takes a sixth argument, `peer:
  Option<SocketAddr>`. Pass `None` for a transport with no address to report;
  it is not a "trusted source" signal, it means unknown.
- **Breaking**: `H2Fallback::handle` takes a fourth argument, `peer:
  Option<SocketAddr>`. A fallback serves whole connections rather than
  requests, so it never sees a `Request` and had no way at all to learn the
  client address — leaving every request it served attributable only to
  caller-chosen headers, which is the same hole `Request::peer` closes on the
  HTTP/1 path.
- An upgrade handoff is now forfeited when the request body was not read to
  its end, not only when the body outlives the response. Bytes of an unread
  body are still on the wire, and `Upgraded::buffered` is documented as the
  peer's *first post-upgrade frames* — handing body bytes over under that
  contract is the smuggling shape aimed at the upgrade consumer instead of at
  the parser. A handler upgrading a request that carried a body must now drain
  it; previously such a connection was handed off. This applies on **both**
  backends. (The separate, older rule that a *retained* — still-live — body
  forfeits the handoff remains native-only, because hyper's request body is a
  channel endpoint rather than a borrow of the socket, so there is no live
  handle to detect; see `BACKENDS.md`.)

### Fixed

- A shutdown signalled before `serve` began was silently discarded.
  `ServerHandle::shutdown` used `watch::Sender::send`, which fails *and leaves
  the value unchanged* when no receiver exists — and the window between `bind`
  and `serve` is exactly when none does. `send_replace` stores the flag
  regardless, so the workers observe it the moment they subscribe.
- A shutdown landing partway through the worker-spawn loop stopped only the
  workers that had already subscribed, while the rest went on accepting.
  `serve` then blocked in `join` forever with `is_shutting_down()` reporting
  true. Each worker now re-reads the flag at the top of every accept
  iteration rather than trusting `changed()` alone, and the subscription is
  taken once before the spawn loop so no worker can start after the signal
  without seeing it.
- A worker no longer spins a core when `accept` fails persistently. A failed
  `accept` leaves the listener readable, so re-polling it immediately returns
  the same error at whatever rate the core can manage — under thread-per-core,
  one such loop per core, starving the connections already being served on the
  same current-thread runtime. A resource failure (`EMFILE`/`ENFILE` and the
  like) now costs a 10 ms stand-down instead, raced against the shutdown signal
  so the pause can never become shutdown latency. *Transient per-connection*
  errors — `ECONNABORTED`, `ECONNRESET`, `EINTR`, `ETIMEDOUT`, and `EPROTO`
  where the platform's value is known — are retried immediately and logged at
  `debug!`: they mean the client went away between the SYN-ACK and the
  `accept`, and pausing for them would let one peer looping connect-then-RST at
  line rate cap a worker at roughly a hundred accepts per second against a
  ceiling in the tens of thousands. An unrecognized error still backs off.
- A failure to spawn a worker no longer leaves the workers already spawned
  running and unreachable. `serve_with` returned the error on its own, orphaning
  every earlier worker on the bound port — so a caller that logged the failure
  and retried `bind` ended up with two generations of workers serving one
  address. It now signals shutdown and blocks on the teardown of everything it
  started before returning the error.
- A TLS handshake is deadlined by `Limits::header_timeout`. Until it completes
  there is no `TlsStream` for the connection's own timeouts to be armed
  against, so a peer that connected and then said nothing — or stopped halfway
  through a ClientHello — held a task and an fd indefinitely, and under
  `SO_REUSEPORT` could aim every such socket at one worker.

## [0.2.0] - 2026-08-04

### Added

- `hyper-backend` cargo feature: serve connections through hyper's
  `conn::http1` behind the same public API. Compile-time swap; strict parity;
  divergences documented in `BACKENDS.md`. Adds `serve_connection`, the
  backend-selected per-connection entry point.
- `Head::new`, which caches the target's `?` split so `path()`/`query()` no
  longer re-scan on every call. **Breaking:** `Head` gained a private field,
  so literal construction outside the crate is no longer possible — construct
  through `Head::new` (or `parse_head`, as before).
- `backend_differential` fuzz target: drives the same bytes through the native
  `Connection` loop and the hyper backend in one process and cross-checks the
  parity claims BACKENDS.md leaves intact (matching 200-response payloads;
  hyper never serving more requests than the stricter native parser accepts on
  CRLF-framed input).

### Changed

- Set `autobenches = false` so the `parse`, `write` and `e2e` bench targets are
  governed solely by their `[[bench]]` entries, matching the convention the rest
  of the framework's benchmark-owning crates now follow. The comment above those
  entries had claimed this was already the case; it was not.
- Streamed responses on the default (native) backend now coalesce before
  flushing: chunks that become ready within the same poll are written together
  as one flush, while an idle stream still flushes immediately rather than
  waiting for more data. This reduces syscalls on a handler that produces
  several small chunks back-to-back without changing what is observed on the
  wire.
- `Connection::serve` returns `Ok(None)` instead of panicking when a handler
  retains the request `Body` past a `101` response: the upgrade is forfeited
  and the connection is closed cleanly rather than the worker aborting.
- **`Head`'s `target` field is sealed behind accessors.** `Head::target` is no
  longer a public field; use `Head::target()` (and the existing `path()`/
  `query()`) instead. **Breaking**, alongside the `Head::new`-private-field
  change above — both land in the same 0.x minor per this family's policy that
  each 0.x minor is the breaking unit.

### Fixed

- `Config::limits()` silently clamps `max_headers` above
  `Limits::MAX_HEADERS_CEILING` rather than only warning: a caller that reads
  the field back after setting it can no longer observe a value the parser's
  fixed scratch array could never have served in the first place. The
  clamp-with-`tracing::warn!` behavior is unchanged; only the fact that the
  public field's read-back now always matches what will actually be enforced
  is new.
- Duplicate framing-relevant header fields (`Content-Length`,
  `Transfer-Encoding`) supplied more than once by a handler are now dropped
  down to the single value the writer actually frames with, instead of being
  written verbatim alongside it.
- A `304` response's `Content-Length`, when a handler supplies one, is now
  always written in decimal — a non-decimal value the handler happened to
  hand in was previously passed through unchanged.
- The `hyper-backend` bridge now matches native on `204` and `Content-Length`
  framing parity: a `204` drops any handler-attached body and framing field
  identically on both backends, closing a divergence between them.
- **Chunked line-length limits were bypassable by packetization.** The bound on
  a chunk-size line and on a trailer line was enforced only while the decoder
  was still waiting for the terminating LF. A peer that delivered an over-long
  line in a single segment arrived with the LF already present, so the length
  was never checked and the line was accepted whole — meaning the limit
  constrained only senders that dribbled bytes, which is the opposite of the
  threat. Both limits now apply however the input is split. The trailer path
  additionally reported the wrong error depending on arrival: `MissingCrlf`
  when dribbled, `TrailerTooLarge` when delivered at once; it is now
  `TrailerTooLarge` either way.

- **Two remaining response-desync vectors closed.** A 204, 304 or 1xx response
  now drops any body a handler attached: the writer already suppresses their
  framing field, so writing body bytes anyway left them unaccounted for and a
  keep-alive peer read them as the next response. And a handler
  `Content-Length` that disagrees with the body it framed is dropped in favour
  of the true length, rather than trusted verbatim — response splitting reached
  through arithmetic instead of through a CRLF.

- **Request smuggling on the fixed-length body path.** `take_buffered` is
  bounded by what the body is owed, but `fill` is not — it hands over the whole
  socket read. When a `Content-Length` body straddled two reads and the second
  carried the front of a pipelined request, those bytes were dropped while the
  body still reported itself fully read, so keep-alive survived and the peer's
  response queue shifted by one. The chunked decoder already returned its
  residue; the fixed-length arm now does too.

- Every deadline in `Limits` is now enforced against something that polls it.
  `body_timeout` was armed and never awaited, so it had no effect at all — and
  its test passed by reaching the idle timeout instead. `write_timeout` now
  covers every flush of a streamed body rather than only the final write.
- Handler-supplied header and trailer values containing CR, LF or NUL are
  rejected, and `HeaderId::Other` names are re-validated as tokens. Response
  splitting is request smuggling run backwards, and the framing checks now
  consult what was actually emitted so a dropped `Content-Length` cannot leave a
  response undelimited.
- `Transfer-Encoding` on an HTTP/1.0 request is rejected (the TE-downgrade
  smuggling vector), and `#` is rejected in the request target — RFC 9110 §7.1
  puts a fragment outside it, and no RFC 9112 §3.2 form admits one.
- `Response::upgrade`, `BufPool` and `Limits::max_pipeline_depth` are removed.
  Each was public API that did nothing: the callback was only ever dropped
  unrun, the pool had no call sites while the README documented its
  observability, and the pipeline cap was never read.

### Added — `0.1.0` (new crate)

A zero-allocation HTTP/1.1 server layer. The steady-state request path — parse,
dispatch, write — performs no heap allocations at all, which
`tests/alloc_regression.rs` asserts against a budget of zero per request.

Types:

- `Method` — well-known methods are unit variants, so dispatch is a discriminant
  comparison; an unrecognized token is carried as `Method::Other(ByteStr)`.
  Includes `QUERY` (draft-ietf-httpbis-safe-method-w-body). `From<&str>`,
  `From<String>`, `PartialEq<str>`, `PartialEq<&str>` and `Display` let it stand
  in for the `String` it replaces at a call site.
- `ByteStr` — an immutable UTF-8 string backed by `Bytes`, so a request target or
  header value can be a refcounted slice of the connection's read buffer rather
  than a fresh `String`. Derefs to `str`; `Hash` delegates to `str` so the
  `Borrow<str>` impl is sound for map lookups.
- `HeaderId` — well-known header names as an enum, with `header::intern` mapping
  a name to one (lowercasing an unrecognized name so lookups stay
  case-insensitive), and `HeaderVec` keeping 16 headers inline.
- `Version`, `Limits`, `ConnConfig`, `Connection`, `Request`, `Response`,
  `DateCache`.

Framing follows RFC 9112 §6: `framing::decide` resolves `Transfer-Encoding` and
`Content-Length` together and rejects the combinations that enable request
smuggling, including `Transfer-Encoding` on an HTTP/1.0 request (the TE-downgrade
vector). Request targets are validated against RFC 3986's character set and
RFC 9112 §3.2's four target forms; a `#` fragment is rejected, since RFC 9110
§7.1 puts it outside the request target.

The reverse direction is covered too: a handler-supplied header or trailer whose
value contains CR, LF, or NUL — or whose `HeaderId::Other` name is not an RFC
9110 token — is dropped rather than written, and the writer frames the response
as if it had never been supplied. Response splitting is request smuggling run
backwards.

Every deadline in `Limits` is enforced against something that polls it: the
header and idle deadlines against the head read, the body deadline against the
handler call itself, and the write deadline against *every* flush of a streamed
response rather than only the last.

Protocol upgrades leave through `Connection::serve`'s `Ok(Some(Upgraded))`.
`Server` has no upgrade-consumer hook and closes such connections; a service that
upgrades must drive `Connection` itself.

`Connection` is `!Send` by design — it holds `Rc`s — and is driven on a
thread-per-core runtime with `SO_REUSEPORT`.

The crate keeps `#![forbid(unsafe_code)]`; the counting allocator the regression
test needs lives in the test target, not the library.

Fuzzing: three `cargo-fuzz` targets (`parse_head`, `chunked`,
`framing_differential`). The differential target compares framing decisions
against hyper and panics only when both implementations accept a message but
disagree on its body length — which is what a smuggling primitive looks like.

## [0.1.1] - 2026-08-04

### Fixed

- Requirements on sibling armature crates name a minor instead of `0`. Under
  Cargo's 0.x rules `version = "0"` matches any release ever made, and edition
  2024 selects the MSRV-aware resolver, so a consumer declaring an older
  `rust-version` was handed the oldest version satisfying it — resolving
  `armature-core = "0"` on Rust 1.89 produced `armature-core 0.2.3` while an
  explicit `armature-core = "0.8"` elsewhere in the same graph pulled 0.8.2.
  Two copies of core, and a build failing on symbols the older one lacks. Each
  0.x minor in this family is a breaking change, so the requirement now names
  one. No API change.

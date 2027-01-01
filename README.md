# Syntra Rust

Embeddable Rust implementation of Syntra 1.0 with an integral Noise-based
encryption layer, bounded message codecs, client/host runtimes, negotiated
update/recovery and full-state persistence adapters. Native drivers compose the
portable encryption kernel and message runtime with platform I/O.

The `syntra_core::secure_channel` module owns cryptographic state, separate from
runtime scheduling and socket policy. Encryption is integral to the protocol. See
[CONNECTION.md](CONNECTION.md) for current architecture and embedding boundaries.

Cargo package versions are separate from the Syntra wire version. Features
documented as candidates remain experimental.
No formal conformance or independent security-review verdict is claimed.
`syntra-rs` owns its wire contract. The historical Protobuf schema from this
repository's `b99f56b` revision is in [`proto/syntra/v1`](proto/syntra/v1).
`syntra_core::proto` exposes its prost types, including `Frame`, `RpcRequest`,
and `RpcResult`. The Rust implementation defines validation, session behavior,
record protection, and carrier bindings.

**Upgrading from [#54](https://github.com/tinkle-org/syntra-rs/pull/54):** the
Bebop and Protobuf encodings are incompatible, but both use wire version **1**.
Coordinate the switch on clients, hosts, and any application-owned frame pumps.
There is no format negotiation, dual decoder, or fallback for a mixed deployment.

Use **Rust 1.89.0** for production builds and current verification. The
crate MSRV floor is **1.89**; it is a build compatibility constraint, not a
security recommendation. Production binaries must be built with a
security-patched toolchain. Current dependency pins are:

| Dependency | Version |
| --- | --- |
| `prost` | =0.14.6 |
| `snow` | =0.10.3 |
| `getrandom` (core) | 0.4 |
| `tokio` | 1 |
| `tungstenite` / `tokio-tungstenite` | 0.30 |
| `rustls` | 0.23 |

Cargo package release configuration is in [release-plz.toml](release-plz.toml).
The public package set is `syntra-core`, `syntra-runtime`, `syntra-net` and
`syntra-ffi`; `syntra-integration` remains unpublished test infrastructure.
Each package is released separately on crates.io, not as a workspace bundle.

## Default: native async workspace

The default build needs no CGO or native library beyond the Rust toolchain.
`cargo build` uses the committed bindings; it does not download a schema compiler.

```sh
export RUSTUP_TOOLCHAIN=1.89.0
cargo build --locked
cargo test --locked
```

The workspace has five members. The four root `default-members` are `syntra-core`,
`syntra-runtime`, `syntra-net` and `syntra-ffi`. The extra `syntra-integration`
member is selected by `--workspace` and enables `syntra-net`'s `tcp` and
`websocket` features through its dependency.
CI separately checks socket-free defaults and explicit carrier features;
a workspace run alone does not prove default feature isolation.

## Workspace and scope

| Crate | APIs / source |
|---|---|
| `syntra-core` | Envelope codec, validation, handshake and protocol state; integral encryption in `syntra_core::secure_channel`: `Context`, `ClientHandshake`, `respond`, `Channel`, `Secret32`, `KeyStore`; no sockets or message-runtime dependency |
| `syntra-runtime` | Transport-independent `Initiator`/`Host`, sessions, RPC correlation, notifications, recovery drivers |
| `syntra-net` | Native record driver, TCP/WebSocket I/O, trusted application TLS composition, optional rustls WSS, managed networking, explicit routes/proxies, candidate HTTP/HTTPS connections and enrollment reference |
| `syntra-ffi` | Native C ABI with explicit production and test-fixture modes; [optional UniFFI adapter](#optional-uniffi-tcp-adapter) |
| `syntra-integration` | Unpublished fixture peer and Docker carrier integration tests |

For downstream native TCP use, depend on `syntra-net` with `default-features = false`
and `features = ["tcp"]` when the application owns a Tokio runtime, or select
`features = ["managed"]` for the library-owned runtime/reconnect lifecycle.
See the [package README](crates/syntra-net/README.md) for the dependency declaration,
security inputs, and native/WASM boundaries. Once the `1.0.0` crates are
available on crates.io, use `1.0.0` for `syntra-net` and any direct
`syntra-core` or `syntra-runtime` dependencies. If you remain on a release
candidate, keep those direct dependencies on the same RC version.
For `syntra-ws` callers, [Dial and call](#dial-and-call) shows the `syntra-net`
connection inputs and explicit shutdown; changing the dependency name alone is not enough.

Runtime byte channels exchange serialized `Frame` values inside the embedder.
Supplied connection drivers compose them with encrypted record framing and
bounded I/O. The plaintext frame boundary is not an unencrypted Syntra mode.
WSS additionally requires a verified TLS connection; it does not replace Syntra encryption.

`syntra-net` has empty default features (`default = []`), exposing the native
carrier-neutral `pump` without socket dependencies. Select capabilities explicitly:

| Feature | Capability |
| --- | --- |
| `tcp` | Encrypted TCP dial, connected-stream composition, admission-bounded listener and `routes` module |
| `cross-carrier-candidate` | Explicit opt-in sequential cross-carrier route policy; enables only `tcp`, with no implicit HTTP, TLS, managed runtime or reconnect support |
| `http` | Candidate HTTP/HTTPS Noise/RPC connections, listeners and raw codec/pair APIs; enables `syntra-core/http-candidate`, `getrandom` and the application `tls` boundary, without implying WebSocket or a TLS implementation |
| `websocket` | WebSocket framing/HTTP upgrade and loopback WS; application `tls` boundary, with no production TLS implementation dependency |
| `tls-rustls` | Enables `websocket` plus optional rustls, native trust roots and Tokio TLS convenience APIs for WSS |
| `reconnect` | Bounded reconnect helper with generation-fenced calls and explicit lifecycle controls |
| `managed` | Enables `tcp` and `reconnect`; owns runtime/clients/TCP listeners; add `websocket` for WS/WSS listeners or `http` for candidate HTTP/HTTPS listeners |
| `media` | Enables `managed`, bundled SQLite, and SHA-256; adds returning-mode TCP lanes with slot and byte limits, optional interactive update restore, and immutable versioned transfers. See [MEDIA.md](MEDIA.md). |
| `proxy` | Enables `tcp`; SOCKS5 and HTTP CONNECT tunnels, plus real HTTP forwarding through `routes` when combined with `http` |
| `native-enrollment` | Native SQLite enrollment reference |

Low-level drivers require a caller's native Tokio runtime; `Network` owns its
runtime and can be used from ordinary threads. Portable WASM embedders use core
and runtime with platform-owned I/O. TCP/WS/WSS connections always use Syntra encryption.
Native encrypted TCP is a supported production carrier; WS is restricted to
loopback development use. Ordinary route selection remains same-carrier;
cross-carrier failover requires the explicit candidate API and policy below.

`routes::client_routes` takes a `RouteConfig` with explicit, preprovisioned socket
addresses and a separate endpoint/URL allowlist. Each attempt selects one route
round-robin and obtains fresh security/credential inputs. Routes retain one
carrier: direct TCP, WS or WSS, or proxied TCP/WSS with `proxy`. WSS routes use a
trusted application TLS provider. With `http`, routes also support candidate
HTTP/HTTPS directly or through SOCKS5/CONNECT, plus real HTTP forward-proxy
requests via `Route::HttpForward`. HTTPS always uses application TLS on both
streams; forward-proxy mode is explicit plain outer HTTP with integral Noise.
Reconnect policy belongs to the owning client;
routes add no discovery or automatic replay.

### Candidate cross-carrier failover

The new `cross-carrier-candidate = ["tcp"]` feature adds
`routes::CrossCarrierPolicy { permitted_carriers: Vec<Carrier> }` and
`routes::client_routes_cross_carrier(RouteConfig, policy, inputs)`. Its callback
has shape `Fn(&Endpoint) -> Result<(ClientConfig, Vec<u8>), Error>` and supplies
fresh, independently provisioned security settings and credentials for the selected
endpoint. The returned connector has shape `Fn(EstablishmentBudget) -> DialFuture`.
Compose it with `Network::client_with_budget` (`managed`) or
`ReconnectingClient::new_with_budget` (`reconnect`); use
`new_with_recovery_and_budget` for fresh recovery negotiation per generation.
The budget-aware APIs carry the owner's cutoff through carrier I/O and any
required recovery negotiation.

A polled future attempts at most one route, selected round-robin; one supervisor
owns sequential retry counts, outage limits, backoff and control/generation fencing. The entire
route set, allowlist and bounded nonempty carrier policy are validated before
inputs or dialing. WS is excluded. `client_routes` remains same-carrier even
when Cargo features are unified. Permitting TCP explicitly allows absence of
outer TLS; Noise remains mandatory. TLS-mandatory deployments permit only WSS
and HTTPS. Retries never create an unlisted direct route, replay an RPC, or
transfer a live connection. See [CROSS-CARRIER.md](CROSS-CARRIER.md) for policy, failure
boundaries, enrollment constraints and validation commands.

Credential verification is host-owned. `Authenticator` verifies opaque hello
bytes and returns a `Principal`; `AllowAnonymous` and static-token helpers
are test/example conveniences, not credential verifiers. After encrypted
establishment, `AuthenticatorFactory::create(&VerifiedIdentity)` receives freshly confirmed
channel context and constructs the application's `Authenticator`, which still
verifies the explicit hello credential. Same-principal binding, current validity
and periodic revocation checks are host contracts, not a supplied identity system.
An empty credential never implicitly means "use the channel principal."

`Handler::authorize` runs before every method's handler effects. **The
default denies every RPC.** Use a principal-aware policy, or `AllowAll` for
an explicit allow-all deployment. A permission denial leaves the connection
usable; an expired/revoked binding reported as `UNAUTHENTICATED` withdraws
the principal, settles other calls and closes the connection.

### Dial and call

The native examples run a local client and server using the library-owned worker
pool, bounded readiness waits and explicit shutdown reports:

```sh
cargo run --locked -p syntra-net --no-default-features --features managed --example managed_tcp
cargo run --locked -p syntra-net --no-default-features --features managed,websocket --example managed_wss
cargo run --locked -p syntra-net --no-default-features --features managed,websocket,cross-carrier-candidate --example managed_wss -- --failover
cargo run --locked -p syntra-net --no-default-features --features managed,http --example managed_http
cargo run --locked -p syntra-net --no-default-features --features managed,http --example managed_http -- --https
```

The WSS example supplies an application TLS provider and an explicitly trusted
local certificate. Its TLS dependencies are example-only; the `websocket`
production dependency graph does not select a TLS implementation.
With the candidate feature, `--failover` first attempts a deliberately unresponsive
local TCP endpoint, then establishes provider-verified WSS under the same reconnect
policy. It checks route order, encrypted echo and complete owned shutdown.
The HTTP example exercises the candidate carrier; `--https` supplies
application TLS for both persistent streams without enabling WebSocket.

Enable `syntra-net`'s `tls-rustls` feature and use
`syntra_net::websocket::connect` for native WSS. Supply a
`syntra_core::secure_channel::ClientConfig` whose context binds
`Carrier::SecureWebSocket`, an authenticated Noise server pin and exact provisioned
scope. The client is ready to call when
the connection succeeds:

```rust,ignore
let client = syntra_net::websocket::connect(
    "wss://example.service/syntra/1.0/ws", security, credential, runtime, limits,
).await?;
let result = client.conn.call("/example.Service/Method", b"hello".to_vec(), 1000).await?;
client.close().await;
```

The [connection guide](CONNECTION.md#records-and-carriers) describes
`connect_with_roots`, `TlsServerSettings::new`, `accept_tls_stream` and
application-provided TLS composition. With `websocket` alone, a trusted
`tls::TlsProvider` must perform real TLS and certificate validation; its metadata
is not a self-asserted substitute for those checks. The engine checks the completed
connection's authority, role, TLS 1.3, HTTP/1.1 ALPN and disabled early data under
the original attempt budget. Provider selection and review belong to the application.
The canonical endpoint is
`/syntra/1.0/ws`, with exactly the `syntra.1.0` subprotocol. WSS requires
a verified TLS 1.3 connection as well as the Noise pin. Ordinary APIs do not
automatically fall back to TCP; only the separately permitted candidate can
select it on a later retryable attempt. WS is excluded from that candidate.
The opt-in `reconnect` feature's `ReconnectingClient` owns a bounded reconnect
loop with explicit `ReconnectConfig` and pause/network/wake controls. Its status
receiver returns owned current-state snapshots, and calls/results are fenced by connection
generation. `CoreReady` is not recovery readiness, and mutations are never
automatically replayed. See [the client source contract](crates/syntra-net/src/client.rs)
for fresh connector inputs, retry budgets, failure classification and shutdown.

Dialing has a **15-second total connection attempt budget**, including
socket/TLS/upgrade, Noise and message readiness. On the responder, Noise
establishment and the client's encrypted-hello confirmation share a five-second
channel limit.
The returned client's lifetime is independent of the dial future: always close it.
These low-level connect functions do not reconnect. Reconnect is opt-in through
the client wrapper; each selected carrier retains its security requirements and
neither path automatically replays RPCs.

The `tcp` feature's `tcp::Listener::bind(address, maximum_connections)` acquires
admission before accepting; new accept calls backpressure when the limit is
reached. Close is abortive by default and bounded; `close_gracefully` shares one
absolute grace deadline across runtime drain and carrier flush. See
[CONNECTION.md](CONNECTION.md#budgets-emission-and-lifecycle) for ownership, budgets
and the adapter-owned graceful protocol.

After hello/ready, each host connection uses an asynchronous FIFO writer.
Queued plus active writes are bounded by the runtime writer capacity;
saturation terminates the connection with `RESOURCE_EXHAUSTED`. Each write
defaults to a ten-second timeout for one frame's complete record sequence.
Shutdown retires cipher state and runs transport-loss teardown so pending calls
settle as unknown outcomes. Use `shutdown_transport` and the runtime shutdown
report to distinguish joined completion from retained incomplete work; see
[connection ownership](CONNECTION.md#budgets-emission-and-lifecycle).

Custom initiator writers must pass each **original `Vec<u8>`** dequeued from
the byte-pump receiver, without cloning or reallocating, to
`Initiator::prepare_outbound` exactly once immediately before synchronous
carrier handoff/encryption. `None` skips a retired item; `Some(bytes)` carries
the live request with floored positive remaining milliseconds. Finish that
unit in order or abort the carrier. Never re-gate fragments or ciphertext.
The receiver still yields one serialized `Frame` per `Vec`; see
[CONNECTION.md](CONNECTION.md#budgets-emission-and-lifecycle) for the handoff contract.

Application payload schemas, identity systems, messenger subscriptions,
presence, JSON gateways, service discovery and gRPC clients are outside the
workspace's scope. HTTP upgrade and CONNECT tunneling also serve the
WebSocket/proxy paths. `proxy::HttpForwardTarget` is metadata only;
`routes::Route::HttpForward` performs the candidate HTTP forward requests.
UDP is deferred.
Reliable-session helpers do not claim exactly-once effects or make arbitrary
RPC retries safe. Recovery cursors and payloads stay opaque. The
update/recovery binding is explicitly configured and negotiated as described below;
local helpers do not themselves supply wire behavior or durable effects.

### Candidate HTTP/HTTPS connections

The explicit `http` opt-in composes paired HTTP streams with actual Noise,
encrypted hello/ready and RPC through the shared kernel/runtime/pump.
`Carrier::Http` and `Carrier::Https` use candidate codes 4/5; default core builds
reject them. HTTPS requires a trusted application TLS provider on both streams.

```rust,ignore
use syntra_net::{http, EstablishmentBudget};

let budget = EstablishmentBudget::new(clock, limits.attempt_timeout)?;
let client = http::connect_with_budget(
    destination, authority, provider, security, credential, (runtime, limits), budget,
).await?;
let reply = client.conn.call("/example.Service/Method", b"hello".to_vec(), 1000).await?;
client.close().await;
```

Here `provider: None` requires `Carrier::Http`; `Some(provider)` requires
`Carrier::Https`. The pin, scope, destination and authority are provisioned
independently. Connected-stream APIs and `http::bind(ServerConfig)` expose the
same candidate connection path; the listener returns a control handle and a
`ServerRun` owner to drive and retain through shutdown. With `managed,http`,
`Network::listen_http`/`listen_https` own that run and return `ManagedHttpServer`.
The raw `codec`, `client_pair` and `server_pair` APIs remain separate lower-level
building blocks; raw record admission alone proves neither Noise nor RPC readiness.

HTTP/HTTPS support is experimental and disabled by default. See
[the candidate connection guide](CONNECTION.md#candidate-httphttps-connections).

### Negotiated update/recovery

Configure `Host::configure_recovery(service)` while CONNECTED, before hello.
For the native protected record driver, wrap the existing factory with
`RecoveryAuthenticatorFactory::new(base, service)`; the accept path configures
the service before consuming the encrypted hello. The service binds the actual
Core principal and invokes the application's bounded `RecoverySource` policy.
With no configured service, recovery calls return `UNIMPLEMENTED` and Core
interoperability remains available.

`recovery::wire_client::RecoveryClient::new` attaches one immutable inbox to its
Initiator. Explicit ACTIVE negotiation enables recovery routing before the generic
lossy notification queue. Typed APIs implement all nine methods, fixed-boundary
rounds, replay and snapshot fencing, bounded retries and subscriber-local overflow.
Snapshot installation preserves the provider generation; only declared scoped
provider loss or a shared rebase changes it. Mixed notification protocols require
explicit demultiplexing, not a failed-decode fallback.

Applications supply recoverable source-side issued checkpoint/snapshot bindings
and full-state persistence under `(principal, stable stream, generation, checkpoint)`.
`recovery::persistence::FileRecoveryStore`, available on native targets with
`syntra-runtime/file-store`, is a single-writer full-record reference with atomic
replacement and uncertainty reporting, not encrypted credential
storage or a production source/history database. On Windows, use a private
directory on a local NTFS volume. Initialize the store once before restricting
write access to its parent: the first open must flush the parent even when the
directory already exists. Later opens do not need parent write access.
A digest or memory store is not durable-effect evidence.
See [the persistence source contract](crates/syntra-runtime/src/recovery/persistence.rs)
for ownership and storage assumptions. WASM embedders supply their own durable
store; the native ABI has a separate
[typed recovery-client contract](crates/syntra-ffi/include/syntra_recovery.h).
These APIs do not make automatic mutation replay safe or establish formal conformance.
The recovery service's `profile_version` fields version this negotiated extension;
they do not select a different encryption protocol.

### Resource bounds and validation

- `ConnectionConfig::default().max_outstanding` is 32. Validated runtime
  constructors require 16..=1024, with writer/notification capacities 1..=1024
  (both default 256). Use `try_new*` for fallible construction; `new*`
  constructors panic on invalid configuration. Stricter execution/principal
  admission quotas are separate from the supported Core concurrency floor.
- A serialized frame is limited to 1 MiB, including envelope overhead. A
  payload at a separate application limit can therefore fail encoding.
  Failed request encoding retires any reserved ID and cleans its registration.
  The absolute call budget starts before readiness/writer queue waiting.
- The initiator's bounded notification queue drops the newest notification and
  counts losses when saturated. Host output has bounded writer backpressure
  and separately charged terminal-output slots. Negotiated recovery has
  per-H data/control routing before this generic queue. Platform lifecycle and
  shutdown need separate verification at each embedding boundary.
- Syntra encryption limits ciphertext records to 65,535 bytes and plaintext to 65,519
  bytes; the encrypted frame stream may span records. Lifetime is at most 24
  hours or 2^32 records per direction. Transport `Limits::validate` also validates the
  shared runtime configuration. Default factories share a process-wide budget
  of 1024 live executions across connections/replacements; custom factories
  can return a retained host/principal budget. External work must retain its
  execution lease until it stops. See
  [CONNECTION.md](CONNECTION.md) and the source contracts for clocks, cancellation requirements and
  revocation checks.
- Decode peer input with `syntra_core::decode_frame(bytes, ctx)`, not raw
  `prost::Message::decode`. Core checks the encoded size, nesting, and raw
  `oneof` occurrences before prost can collapse duplicate alternatives. It
  validates the frame against connection state before dispatch. Application
  payloads remain opaque to the envelope codec.
- Request IDs are permanently non-reused and ordered at FIFO enqueue/emission;
  host high-water violations close without an offending-ID result. Pending
  terminal gates check the deadline first; previously selected outcomes stay
  terminal. See the [core](crates/syntra-core/src/lib.rs) and
  [runtime](crates/syntra-runtime/src/lib.rs) source contracts.

## Host-local request budgets

`Handler::request_budget(&Principal, &str, &[u8]) -> Option<Duration>` optionally
shortens an application RPC's deadline. The selector runs after
bounded envelope/method validation and ordered request-ID consumption, before
initial authorization. Its payload is opaque, bounded, untrusted data. The callback
must be prompt, nonblocking and side-effect-free; FIFO admission remains held,
but protocol mutexes, raw-I/O gates and lifecycle guards are released around it.
Lifecycle state is reacquired and rechecked before authorization, then retained
through authorization and request registration to serialize terminal reservation.
Built-in update/recovery RPCs retain their separate routing and source policy.

The effective deadline is original complete-frame receipt plus the minimum of
the effective wire/default timeout, deployment maximum and optional host cap.
Queueing, selector execution and authorization all consume that same budget.
`None` preserves existing limits; `Some(Duration::ZERO)` expires immediately,
and a longer cap, including `Duration::MAX`, cannot extend or overflow them.
Expiration is rechecked before handler construction and terminal selection;
an already selected result remains immutable.

The additive hooks use `syntra_runtime::elapsed::ElapsedDeadline`, which carries
the host's clock and offers `check`, `remaining`, `expired` and `run`:

| API | Budget and compatibility |
| --- | --- |
| `Handler::authorize_with_budget(principal, method, budget)` | Same request-wide deadline; synchronous/nonblocking, defaults to existing `authorize` (fail-closed) |
| `RequestContext::budget()` | Readonly clone of that deadline for cooperative application/storage work, including ordinary RPCs |
| `Authority::observe_with_budget(transition, budget)` | Existing read timeout restricted by prior freshness and terminal cutoff; defaults to `observe` |
| `Authority::commit_with_budget(transition, lease, budget)` | Terminal cutoff with teardown tail excluded; defaults to `commit` |

Existing handlers, closure/FFI adapters and authority implementations keep their
default behavior. `AllowAll` forwards the selector and context/execution hooks;
its authorization, including the default budget-aware delegation, still explicitly
bypasses the inner policy. Custom forwarding adapters must preserve these hooks.
These are SDK-local APIs with no wire, schema or peer-option change. Cooperative
callers must bound their own I/O and retain execution leases through actual work.
Timeout does not establish rollback, prevent a late durable commit, or guarantee
receipt delivery. See [terminal deadlines](TERMINAL_RECEIPT_DESIGN.md#deadline-and-retained-cleanup).

## Optional terminal receipt

Native TCP supports a default-disabled terminal result for an authorized
self-withdrawing operation. Use `AuthenticatorFactory::terminal_receipt` for a
fixed payload, or `terminal_methods` to configure fixed and outcome methods on
the same verified binding. An outcome method allows 1–8 non-sensitive payloads.
The handler calls `context.retire(expected_revision).await`; the authority adapter
owns the mutation. An owned withdrawal with a pending application result cannot
authorize output. After `commit` returns, `retire` requires fresh final evidence:
for an outcome method, the durable result for that same operation selects the
payload. The handler returns that `HandlerOutcome` without waiting for delivery.
A selected outcome, complete local writing, peer observation,
and joined cleanup are different facts. Loss is unknown and never automatically
retried or replayed.

The typed policy replaces the ordinary connection guard; combining it with an
independent generic guard is refused. The runtime fences ordinary traffic and
retires actual recovery attachments before transition. Raw/custom record, WASM,
C frame-pump, WS/WSS, and HTTP/HTTPS paths do not support terminal effects. The
[opt-in UniFFI TCP listener](#optional-uniffi-tcp-adapter) uses the native writer. Existing clients
using the Protobuf wire format parse the ordinary `RpcResult`, with no new
wire message or peer option. See
[API, support, tests, and evidence limits](TERMINAL_RECEIPT_DESIGN.md).

## Native FFI

Default `syntra-ffi` builds export no Syntra C ABI. Select the production
frame-pump ABI explicitly; its header is
[`syntra_production.h`](crates/syntra-ffi/include/syntra_production.h).
The `production` frame pump uses the shared Initiator/Host runtime and typed recovery client.
It exposes a low-level plaintext frame boundary, not a complete protected Syntra
connection. The embedding driver must supply Syntra encrypted establishment,
record protection and the selected carrier's security and ordered I/O.
`SYNTRA_CAP_RECORD_PROTECTION` remains unset. TLS alone does not complete this
interface's Syntra implementation. The test-fixture loopback ABI is a separate
build for tests only.

For a client that should **not** implement a frame pump, `managed-media` adds a
separate protected TCP client to the production artifact. It does not change
`syntra_t` or its capability mask. See [managed C usage, transfer resume, and
build commands](MEDIA.md#use-the-managed-c-client).

```sh
cargo build --locked -p syntra-ffi --no-default-features
cargo build --locked -p syntra-ffi --no-default-features --features production
cargo test --locked -p syntra-ffi --no-default-features --features production
cargo test --locked -p syntra-ffi --no-default-features --features test-fixture
python3 crates/syntra-ffi/tests/build_contract.py
```

`test-fixture` exports the separate blocking loopback ABI for tests only;
do not ship it or enable it through `--all-features`. The build-contract
check needs Python 3, `nm`, a C compiler and the WASM target. It builds
isolated artifacts, checks exports, runs C smoke tests and verifies the
expected FFI WASM rejection for default, fixture, production, managed-media, and
UniFFI builds.

### Optional UniFFI TCP adapter

Enable the TCP adapter with `cargo build --locked -p syntra-ffi --features uniffi`.
It uses procedural macros with UniFFI pinned to `=0.31.0`. Default features remain empty, the
`production` and `managed-media` C ABIs are unchanged, and `test-fixture` cannot
be combined with `uniffi`. The released `syntra-ffi-v1.0.0-rc.9` tag remains
C-only and does not include this feature.

The adapter exposes a native-only encrypted TCP host and client. Both
`listen_tcp` and `listen_tcp_with_request_policy` use static RPC rules keyed by
principal, channel mode, and method; unmatched requests are denied. These
listeners still use `HostCallbacks::lookup_key` for Returning key lookup and
reject empty hello credentials and the `anonymous` principal.

[Host callbacks](crates/syntra-ffi/src/uniffi_api/host.rs) can run concurrently.
`lookup_key`, `admit`, `handle`, the three `HostPolicyCallbacks` methods, and
all [request-policy callbacks](crates/syntra-ffi/src/uniffi_api/request_policy.rs)
receive a `WorkContext` and must use it to honor deadlines and cancellation
cooperatively.

When used for Returning connections, `binding_active` receives only a
`VerifiedChannel`, has no `WorkContext`, and must return promptly.
The host waits at most 100 ms for the validity check, or less if an earlier
cutoff applies; a timeout fails the check closed without stopping a callback
that has already started.

No callback may wait on blocking transport calls or leave work running after
it returns.

`listen_tcp_with_request_policy` and `listen_tcp_with_host_policy` support
optional request caps and terminal methods. A read-only `request_cap` callback
may shorten the deadline for a configured method. Its wait is bounded to 25 ms
or the earlier RPC cutoff; it must not wait on network or storage. The returned
cap applies from receipt of the complete frame, not from the callback. Failure
denies the call rather than dispatching it under a longer deadline.

For configured Returning calls, a read-only callback can request retirement
with an expected authority revision. The native coordinator reserves the reply
and fences the writer before calling commit. Only fresh, matching durable
evidence can select one predeclared result. For a listener with terminal
methods, `observe_terminal` replaces `binding_active` for **all** Returning
peers, including before Ready and for ordinary traffic. It must enforce complete
binding validity, expiry and revocation. Successful local writing does not prove
peer receipt. A timeout does not prove rollback, and shutdown continues to own
foreign work even after the transport stops waiting.

#### Accepted peers and live host policy

Opt in with `listen_tcp_with_host_policy`, which takes `TcpHostLimits` and
`HostPolicyCallbacks` in addition to the host and request-policy callbacks.
This listener ignores `TcpHostConfig.method_rules`; there is no static fallback.
Request caps and Returning-only terminal methods are still optional: leave both
lists in `TcpRequestPolicy` empty to disable them.

`TcpHostLimits` configures explicit listener bounds (zero selects the default
for each field): `max_callbacks` (`16..=1024`, default `64`) for admission,
authorization, and RPC concurrency; `max_concurrent_rpcs` (`16..=1024`, default
`32`); `default_rpc_timeout_ms` and `max_rpc_timeout_ms` (`1..=120_000`,
defaults `30_000` and `120_000`); `writer_capacity` (`1..=1024`, default
`256`); `authorize_timeout_ms` (`1..=5000`, default `250`);
`terminal_read_timeout_ms` (`100..=1000`, default `250`); and
`idle_freshness_ms` (`terminal_read_timeout_ms..=30_000`, default
`terminal_read_timeout_ms`). `TcpHostConfig.max_connections` accepts
`1..=100_000`.

- `accept_peer` receives a `TcpPeer` on a dedicated fast pool before the host
  reads any handshake bytes, isolated from slower admission callbacks. Only a
  timely `true` allows the handshake to proceed. The handle's
  `remote_address()` is the numeric IP and port the OS reported at TCP accept.
  Its `peer_id()` identifies one socket generation on this listener. Neither
  value proves identity, and `TcpHost::peer_ids()` still lists only ready, live
  peers. Socket admission uses the same `attempt_timeout_ms` budget as the
  handshake through Ready.
- Returning key lookup uses `lookup_peer_key` instead of `lookup_key` and gets
  the same `TcpPeer`. The scope, key ID, handle, and epoch in `KeyLookup` are
  unverified routing inputs before proof. Use them to select or reject a key,
  never to bind a principal or run application effects.
- After channel proof, `HostCallbacks::admit` receives the explicit encrypted
  hello credential, even when empty. The application must decide whether to
  accept it and return a valid principal; Rust does not infer one from the
  channel. Only Bootstrap accepts an explicit `anonymous` return. For Returning,
  the same empty bytes are admitted only after `lookup_peer_key` routing,
  channel proof, and `binding_active` succeed; hosts moving from the static
  listeners that relied on early rejection must reject empty credentials in
  `admit` themselves. This does not prove enrollment or authorize any RPC.
- `on_peer_closed(peer_id)` runs once for every peer where `accept_peer`
  returned `true`, after carrier, runtime, and peer callback teardown and before
  `TcpPeer::wait_closed` or `TcpHost::close` completes. Sockets rejected by
  `accept_peer` never invoke `on_peer_closed`.

`HostPolicyCallbacks::authorize` checks the bound peer and canonical method for
each eligible application RPC before request-cap classification or dispatch.
The host waits at most `authorize_timeout_ms` (default `250 ms`) or the
remaining RPC budget, whichever is less. Capacity is bounded by `max_callbacks`,
with at most one unresolved authorization per peer. Only a timely `Allow` can
proceed to normal runtime admission; a timeout, callback error, or unavailable
capacity never permits dispatch.

`Deny` rejects only the call. `Withdraw` cancels that exact peer even if the
authorization wait has already timed out. Returning binding-validity checks
still apply: when `terminal_methods` is configured, `observe_terminal` idle
refresh runs every `idle_freshness_ms / 2` and terminal reservation/commit
reads tighten to `terminal_read_timeout_ms`; without `terminal_methods`,
`binding_active` checks use a `250 ms` interval and `100 ms` read timeout for
`idle_freshness_ms <= 500` (including the `250 ms` default), and an
`idle_freshness_ms / 2` interval with `min(terminal_read_timeout_ms, interval)`
read timeout above `500 ms`. `PrepareTerminal` may also return
`TerminalDecision::Error { code, message }` with a registered nonzero Syntra
code to reject a terminal call without invoking `handle`.

`TcpHost::try_notify(peer_id, payload)` enqueues a notification without
blocking or entering the async executor, returning `ResourceExhausted` when the
writer queue is full or peer lookup, connection state, or emission fencing is
momentarily contended, and `Closed` once closing or fenced. `WorkContext::observe_cancel`
accepts a `CancelObserver` that fires once on context cancellation, commit-gate
revocation, or expiry (returning `None` if already cancelled); cancel or drop
the returned `CancelRegistration` once work completes.

`TcpPeer::cancel()` signals abort for that exact generation, including before
Ready, without waiting. Outside callbacks, `TcpPeer::wait_closed(timeout_ms)`
waits for carrier and runtime teardown, foreign callback workers, and
`on_peer_closed` to be joined, without cancelling the peer. A timeout returns
`ShutdownIncomplete`; retry the wait on the same handle. Dropping the peer
handle does not cancel the socket.

Rust owns the listener, accepted sockets, and callback work, including peers
that never reach Ready. A timeout or cancellation cannot forcibly stop a
callback already running. The peer still counts against the listener limit
until teardown completes. Keep the `TcpHost` and call `close(timeout_ms)`
outside callbacks to stop accepting and join every peer. Retry on
`ShutdownIncomplete`; dropping the host signals stop but does not confirm join.

This is a host-side UniFFI API. It changes no wire messages or peer options,
does not change the C frame-pump ABI, and adds no WASM support.

#### Go smoke tests

The [Go smoke workflow](.github/workflows/uniffi-go.yml) generates one Go/header
pair and tests it against separate Linux amd64 and arm64 static archives. The
build records the Rust commit, Cargo lockfile hash, target, and artifact checksums.
CI uses the commands below on the checked-out Rust revision. A downstream Go
release job can do the same after checking out its reviewed Rust commit, without
copying Rust source into the Go module.

```sh
# Set TOOLS and OUT to paths outside the checkout; OUT must be new or empty.
python3 -B scripts/uniffi-go/check.py install-generator --root "$TOOLS"
python3 -B scripts/uniffi-go/check.py build --out "$OUT" \
  --generator "$TOOLS/bin/uniffi-bindgen-go"
python3 -B scripts/uniffi-go/check.py smoke \
  --native "$OUT/native" --bindings "$OUT/bindings"
```

On the second architecture, check out the same Rust commit. Copy the first
build's entire `$OUT/bindings` directory, including `manifest.json`, and set
`BINDINGS` to the path of that copy. From the repository root, build only the
native archive into a fresh output directory and smoke-test it with those bindings:

```sh
OUT2=$(mktemp -d /tmp/syntra-uniffi-go.XXXXXX)
python3 -B scripts/uniffi-go/check.py build --out "$OUT2"
python3 -B scripts/uniffi-go/check.py smoke --native "$OUT2/native" --bindings "$BINDINGS"
```

Dirty local builds are for development only; CI requires a clean Rust
checkout. The workflow's artifacts are smoke-test inputs, not a published Go
SDK. The raw bindings lack Go callback panic containment; the downstream Go
release must still package and test its guarded module. This workflow does not
push to another repository, publish, or qualify Chorus.

### WASM

```sh
rustup target add --toolchain 1.89.0 wasm32-unknown-unknown
cargo check --locked -p syntra-core -p syntra-runtime --target wasm32-unknown-unknown
python3 crates/syntra-net/tests/target_contract.py
sh crates/syntra-core/tests/run-kernel-browser.sh
```

Core and runtime support portable WASM embedding. `syntra-net` exposes native
drivers; its default WASM build has no driver exports and rejects native features.
`syntra-ffi` is native-only. The kernel browser runner requires a matching
`wasm-bindgen-test-runner` and a browser/WebDriver; compilation alone does not
execute those tests or verify a browser carrier.

## Benchmarks, containers and generated code

Criterion microbenchmarks isolate framing and channel work from real
networks; see [BENCHMARKS.md](BENCHMARKS.md) for timing boundaries and
commands. Container tooling is documented in
[crates/syntra-integration/README.md](crates/syntra-integration/README.md)
and is not run by root `cargo test --workspace`.

Normal builds use committed Rust bindings; they do not run Buf. For schema
changes, see [schema and generated code](CONTRIBUTING.md#schema-and-generated-code)
for the pinned Buf CLI and plugin, regeneration command, and drift check.

Run from the repository root:

```sh
cargo fmt --all -- --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- --no-deps
cargo audit --deny warnings
cargo deny --locked check advisories licenses sources
```

CI uses Rust **1.89.0**. Root tests and benchmarks require no Docker. PR/main CI
runs formatting, clippy, locked tests, FFI contract, WASM compile,
generation drift and security jobs, with required native validation on macOS and Windows.
Scheduled validation periodically rechecks Linux, macOS and Windows and adds
coverage and vulnerability scans. See [CONTRIBUTING.md](CONTRIBUTING.md),
[crates/syntra-integration/README.md](crates/syntra-integration/README.md)
and [BENCHMARKS.md](BENCHMARKS.md).

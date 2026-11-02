# zlcore Protocol Abstraction Layer & QUIC Integration

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-10-30

> 📖 Documentation navigation: [INDEX.md](INDEX.md) (Chinese master: [04_protocols.md](04_protocols.md))

## 1. Design Goal

`zlcore.protocols.*` is a thin facade above `impl`/`backends` so that upstream
apps (zlquic / zlwebserver) never bind to a concrete backend. Implementations
can be swapped without touching callers.

## 2. protocols.udp — Zero-Copy Datagram Facade

[`src/protocols/udp.zig`](../../src/protocols/udp.zig) only re-exports types and
forwards calls; the backend is selected at compile time
(`build_options.enable_zlstack` → zlstack socket or POSIX socket).

Exported types: `Handle` (= backend `UdpHandle`, `u64` on both backends, `0` is
the invalid sentinel), `RecvResult` (= backend `UdpRecv`: `{ n, conn_id,
remote_ip, remote_port }`), `BufferView`/`ZcBuffer`, `PacketBuf` (probed via
`@hasDecl`, falls back to `ZcBuffer`), `UdpDatagramView` (datagram view with
`remote_ip/remote_port/local_port/lease_handle/gso_size`).

Forwarded inline functions: `open`, `close`, `sendTo`, `recv`, `recvZc`,
`recvDatagramZc`, `releaseZcBuffer`. Zero-copy callers must release the lease
via `releaseZcBuffer`, otherwise the buffer lease leaks.

Boundary rule enforced by [`scripts/ci_gate.sh`](../../scripts/ci_gate.sh) Step 2:
`@import("zlink")` is forbidden anywhere under `src/`.

## 3. QUIC Integration — Inverted Dependency

zlcore depends on zlquic (see [`build.zig.zon`](../../build.zig.zon):
`.zlquic = .{ .path = "../zlquic" }`, built with `engine = "hybrid"`);
zlquic stays unaware of zlcore. zlquic implements QUIC protocol logic only
(frames / streams / congestion / connection state machine), while zlcore
injects three providers (all VTable-based, wired in at engine init):

| Adapter | File | Implements | Built on |
|---------|------|------------|----------|
| `zlcore.quic.crypto_provider` | [`src/impl/quic/quic_crypto.zig`](../../src/impl/quic/quic_crypto.zig) | `zlquic.CryptoProvider` | `traits.crypto` |
| `zlcore.quic.transport_provider` | [`src/impl/quic/quic_transport.zig`](../../src/impl/quic/quic_transport.zig) | `zlquic.TransportProvider` | `protocols.udp` |
| `zlcore.quic.tls_handshake_provider` | [`src/impl/quic/quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) | `zlquic.TlsHandshakeProvider` | `src/impl/tls/` handshake primitives (QUIC labels `"quic key"/"quic iv"/"quic hp"`, bare handshake messages without record layer) |

`zlcore.quic.zlquic` additionally re-exports the engine module itself so
callers need not declare a zlquic dependency.

Link-time defense: the hybrid engine unconditionally compiles `log_helper.c`,
which calls the `pub export` symbol `zlquic_ngtcp2_log_sink`. Under Zig's lazy
analysis the symbol is emitted only if referenced, so `src/lib.zig` references
it once in `test` and `comptime` blocks, guarded by `@hasDecl` for older
zlquic versions.

## 4. zabi — v1 ABI Type Layer Re-export

`src/lib.zig` re-exports zlstack-abi as `zlcore.zabi`, keeping zlcore the
single external contract surface. Event types are not mirrored anymore:
`traits.socket.SocketEvent.typ` and `traits.event_loop.EventType` use
`zabi.EventType` directly (single source of truth, 8 variants including
`reset`). See [07_tls_crypto.md](07_tls_crypto.md) for the crypto subsystem
and [05_backends.md](05_backends.md) for the IPC command table.

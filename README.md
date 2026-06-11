# solana-grpc-proxy

Minimal Pingora-based gRPC proxy for **Solana Yellowstone/Geyser** with
per-token `SubscribeRequest` filtering.

## Features

- **Per-token rules** loaded from TOML files in `rules_dir`
- **Missing/unknown `x-token` → reject** with gRPC `PERMISSION_DENIED` (no default rules)
- **Hot reload** of rules without restart (default every 30s)
- **Concurrent connection limits** per `x-token` via `max_connections`
- **SubscribeRequest validation**: account/owner counts, reject lists, data slices, block flags, transaction filters, blocks_meta, entry
- **Proper gRPC errors**: trailers-only response with `grpc-status` and `grpc-message`
- **Zero external protobuf dependencies** — manual wire format parser
- Based directly on Pingora primitives — no pingap overhead

## Quick start

```bash
cargo build --release
./target/release/solana-grpc-proxy -c config.toml
```

## Configuration

### Main config (`config.toml`)

```toml
listen = "0.0.0.0:10000"
upstream = "127.0.0.1:11000"     # Yellowstone gRPC endpoint
rules_dir = "./rules"
reload_interval = "30s"
log_level = "info"
```

### Per-token rules (`rules/<client-name>.toml`)

See `rules/example.toml` for a full example.

- File name is only a local client label, for example `rules/client-a.toml`
- The file must contain top-level `token = "..."`; this value is matched against the request `x-token` header
- No `x-token`, multiple `x-token` headers, empty token, or no matching token = request rejected with `PERMISSION_DENIED`
- Files without top-level `token` are skipped, so checked-in example files stay inactive

Example request:

```bash
grpcurl -H "x-token: client-a-secret-token" -plaintext \
  -proto geyser.proto \
  -d '{"accounts":{"filter":{}}}' \
  127.0.0.1:10000 geyser.Geyser/Subscribe
```

Example rules file:

```toml
# rules/client-a.toml
token = "client-a-secret-token"
max_connections = 5
```

After a token is accepted by the proxy, the `x-token` header is removed before
the request is forwarded upstream.

## gRPC error codes returned

| Situation | Code | Meaning |
|-----------|------|---------|
| Missing/unknown token | 7  | PERMISSION_DENIED |
| Too many connections | 8 | RESOURCE_EXHAUSTED |
| Invalid filter (too many accounts, rejected address, etc) | 3 | INVALID_ARGUMENT |
| Upstream/internal error | 13 | INTERNAL |

## How it works

1. Client sends gRPC `/geyser.Geyser/Subscribe` request
2. `request_filter` reads `x-token`, checks it has a rules file, enforces `max_connections`, and removes `x-token` before upstream forwarding
3. `request_body_filter` parses each complete SubscribeRequest protobuf frame and validates against per-token rules
4. On reject: sends a gRPC trailers-only error response, drops body, closes connection — no upstream connection is forwarded
5. On pass: proxies bidirectional gRPC stream to Yellowstone upstream

## License

Apache-2.0

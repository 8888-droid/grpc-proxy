# solana-grpc-proxy

Pingora-based gRPC proxy for Solana Yellowstone/Geyser with per-client access
policies and `SubscribeRequest` filtering.

## Features

- Yellowstone-compatible `x-token: <token>` authentication for every gRPC
  method, with `Authorization: Bearer <token>` as a compatible alias.
- Four runtime access modes: `legacy_ip_only`, `shadow_token`, `token_only`,
  and `token_and_ip`.
- IPv4, IPv6, and CIDR allowlists; `token_and_ip` always applies token **AND**
  source-network checks.
- Backward-compatible loading of untouched legacy `<IP>.toml` files.
- Stable `client_id` rules with multiple simultaneously valid tokens for safe
  rotation.
- Hot reload without restart and immediate stream eviction on token revoke or
  effective policy/filter changes.
- Concurrent Subscribe-stream limits per client.
- Strict Yellowstone `SubscribeRequest` validation and proper gRPC errors.
- Subscription audit records use `client_id`; plaintext tokens are never
  written to logs.

## Quick start

The project uses a patched Pingora submodule:

```bash
git submodule update --init
bash patches/apply.sh --check
bash patches/apply.sh
cargo test --all
cargo build --release
./target/release/solana-grpc-proxy -c config.toml
```

## Main configuration

```toml
listen = "0.0.0.0:10000"
upstream = "127.0.0.1:11000"
rules_dir = "./rules"
reload_interval = "30s"
log_level = "info"
```

## Per-client rule format

The filename is an operator label only. `client_id` is the stable identity used
for limits, readback, audit, and stream eviction.

### Standard: token only

```toml
client_id = "5ab13bc7-7fc7-4e33-8f51-7374f0c743d2"
access_mode = "token_only"
tokens = ["sk_current", "sk_rotating"]
max_connections = 5
```

### Pro: token plus IP/CIDR

```toml
client_id = "5ab13bc7-7fc7-4e33-8f51-7374f0c743d2"
access_mode = "token_and_ip"
tokens = ["sk_current"]
allowed_networks = ["203.0.113.10/32", "2001:db8:100::/64"]
max_connections = 5
```

The source address comes only from the real downstream TCP peer. Client-supplied
`X-Forwarded-For` and `X-Real-IP` are ignored. Therefore `token_and_ip` is safe
only on an endpoint topology that preserves the trustworthy source address.

### Migration shadow

```toml
client_id = "5ab13bc7-7fc7-4e33-8f51-7374f0c743d2"
access_mode = "shadow_token"
tokens = ["sk_current"]
allowed_networks = ["203.0.113.10/32"]
```

In shadow mode the IP boundary remains authoritative. Credential presence and
token ownership are observed in structured logs as `valid`, `missing`,
`invalid`, or `unknown_or_mismatched`, without logging the credential. A valid
token alone cannot bypass the IP boundary until the file is switched to
`token_only` or `token_and_ip`.

### Legacy adapter

An existing file such as `rules/203.0.113.10.toml` without access fields is
loaded as `legacy_ip_only` with stable runtime identity
`legacy-ip:203.0.113.10`. This keeps the deployed IP-only catalog working while
Control Plane adopts stable client rule files.

The intermediate pre-Control-Plane format with a single top-level
`token = "..."` is also read as `token_only`; new files should use `tokens`.

## Client request

```bash
grpcurl -H "x-token: $TOKEN" -plaintext \
  -proto geyser.proto \
  -d '{"accounts":{"filter":{}}}' \
  127.0.0.1:10000 geyser.Geyser/Subscribe
```

Existing clients may continue to send `authorization: Bearer $TOKEN`. If both
headers are present, their tokens must match. The proxy rejects ambiguous or
conflicting credentials and removes both `x-token` and `authorization` before
forwarding the request upstream. Missing, malformed, duplicated, unknown, or
policy-incompatible credentials return gRPC `PERMISSION_DENIED` outside
legacy/shadow migration modes.

## gRPC error codes

| Situation | Code | Meaning |
|---|---:|---|
| Access policy denied | 7 | `PERMISSION_DENIED` |
| Connection/churn limit exceeded | 8 | `RESOURCE_EXHAUSTED` |
| Invalid Subscribe filter | 3 | `INVALID_ARGUMENT` |
| Upstream/internal error | 13 | `INTERNAL` |

## Request flow

1. `request_filter` authenticates every gRPC method and strips the credential.
2. For Subscribe, it enforces the per-client connection limit and registers the
   stream for revoke/policy-change eviction.
3. `request_body_filter` parses every complete SubscribeRequest and validates it
   against the selected client's technical filter rules.
4. Hot reload swaps the catalog atomically. Token additions do not interrupt
   existing streams; token revocation evicts only streams using that token;
   policy/filter changes evict all affected client streams.

## License

Apache-2.0

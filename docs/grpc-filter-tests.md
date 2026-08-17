# gRPC Subscribe Filter — Тесты через grpcurl

```bash
export HOST=104.204.140.68:80
export TOKEN=client-a-secret-token
```

Замени `geyser.proto` на путь к proto файлу из yellowstone-grpc-proto.

`x-token` — основной Yellowstone-совместимый заголовок. Совместимый Bearer
вариант также должен проходить:

```bash
grpcurl -H "authorization: Bearer $TOKEN" -plaintext -proto geyser.proto -d '{}' $HOST geyser.Geyser/GetVersion
```

Если переданы оба заголовка, значения должны совпадать; конфликтующий запрос
должен завершиться `PermissionDenied`.

---

## Accounts

### accounts: account filter
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"account":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA","9vruaxeU4HEnj8czkpdyYeScnerqoEAjpuGBHh7kNKbV"]}}}' $HOST geyser.Geyser/Subscribe
```

### accounts: Token Program as owner (should be rejected)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"owner":["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]}}}' $HOST geyser.Geyser/Subscribe
```

### accounts: Token Program as a concrete account (should pass)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"account":["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]}}}' $HOST geyser.Geyser/Subscribe
```

### accounts: owner_reject (should be rejected)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"owner":["11111111111111111111111111111111"]}}}' $HOST geyser.Geyser/Subscribe
```

### accounts: exceed account_max (should be rejected if max < count)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"account":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA","9vruaxeU4HEnj8czkpdyYeScnerqoEAjpuGBHh7kNKbV","EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v","Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB","So11111111111111111111111111111111111111112"]}}}' $HOST geyser.Geyser/Subscribe
```

### accounts: exceed owner_max (should be rejected if max < count)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"owner":["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA","ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL","11111111111111111111111111111111"]}}}' $HOST geyser.Geyser/Subscribe
```

### accounts_data_slice: exceed data_slice_max (should be rejected if max < count)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"account":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"]}},"accounts_data_slice":[{"offset":0,"length":32},{"offset":32,"length":32},{"offset":64,"length":32},{"offset":96,"length":32}]}' $HOST geyser.Geyser/Subscribe
```

---

## Transactions

### transactions: account_include
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions: account_exclude
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"account_exclude":["Vote111111111111111111111111111111111111111","gqXIqGo1ZpSscSlkLCScmW2ero4ovTTwM1CKbjKQHp4"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions: account_required
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"account_required":["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions: Token Program include (should pass)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"account_include":["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions: System Program include (should be rejected)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"account_include":["11111111111111111111111111111111"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions: vote=false without account filters (should be rejected)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"vote":false}}}' $HOST geyser.Geyser/Subscribe
```

### transactions: exceed account_include_max (should be rejected if max < count)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA","9vruaxeU4HEnj8czkpdyYeScnerqoEAjpuGBHh7kNKbV","EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v","Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB","So11111111111111111111111111111111111111112"]}}}' $HOST geyser.Geyser/Subscribe
```

---

## Transactions Status

### transactions_status: account_include
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions_status":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions_status: account_exclude
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions_status":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"account_exclude":["Vote111111111111111111111111111111111111111"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions_status: account_required
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions_status":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"account_required":["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions_status: Token Program include (should pass)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions_status":{"filter":{"account_include":["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]}}}' $HOST geyser.Geyser/Subscribe
```

### transactions_status: System Program include (should be rejected)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"transactions_status":{"filter":{"account_include":["11111111111111111111111111111111"]}}}' $HOST geyser.Geyser/Subscribe
```

---

## Blocks

### blocks: account_include
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"]}}}' $HOST geyser.Geyser/Subscribe
```

### blocks: include_transactions = true (should pass if allowed)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"include_transactions":true}}}' $HOST geyser.Geyser/Subscribe
```

### blocks: include_accounts = true (should be rejected if not allowed)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"include_accounts":true}}}' $HOST geyser.Geyser/Subscribe
```

### blocks: include_entries = true (should be rejected if not allowed)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks":{"filter":{"account_include":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"],"include_entries":true}}}' $HOST geyser.Geyser/Subscribe
```

### blocks: Token Program include (should pass)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks":{"filter":{"account_include":["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]}}}' $HOST geyser.Geyser/Subscribe
```

### blocks: System Program include (should be rejected)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks":{"filter":{"account_include":["11111111111111111111111111111111"]}}}' $HOST geyser.Geyser/Subscribe
```

---

## Blocks Meta

### blocks_meta: within limit
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks_meta":{"filter1":{},"filter2":{}}}' $HOST geyser.Geyser/Subscribe
```

### blocks_meta: exceed max (should be rejected if max < count)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"blocks_meta":{"f1":{},"f2":{},"f3":{},"f4":{},"f5":{},"f6":{},"f7":{},"f8":{},"f9":{},"f10":{},"f11":{}}}' $HOST geyser.Geyser/Subscribe
```

---

## Entry

### entry: within limit
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"entry":{"filter1":{},"filter2":{}}}' $HOST geyser.Geyser/Subscribe
```

### entry: exceed max (should be rejected if max < count)
```bash
grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"entry":{"f1":{},"f2":{},"f3":{},"f4":{},"f5":{},"f6":{},"f7":{},"f8":{},"f9":{},"f10":{},"f11":{}}}' $HOST geyser.Geyser/Subscribe
```

---

## Connection Limits

### max_connections: open multiple streams with same token
```bash
for i in $(seq 1 6); do grpcurl -H "x-token: $TOKEN" -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"account":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"]}}}' $HOST geyser.Geyser/Subscribe & done; wait
```

---

## Missing/unknown token (should be rejected immediately)

```bash
grpcurl -plaintext -proto geyser.proto -d '{"accounts":{"filter":{"account":["pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"]}}}' $HOST geyser.Geyser/Subscribe
```
Expected: `Code: PermissionDenied` / connection reset.

---

## Sample per-client config for testing

```toml
# rules/client-a.toml
client_id = "client-a"
access_mode = "token_only"
tokens = ["client-a-secret-token"]
max_connections = 5

[accounts]
account_max = 3
owner_max = 2
data_slice_max = 2
account_reject = []
owner_reject = [
  "11111111111111111111111111111111",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  "ComputeBudget111111111111111111111111111111",
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
]

[transactions]
account_include_max = 3
account_exclude_max = 3
account_required_max = 3
account_include_reject = [
  "11111111111111111111111111111111",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  "ComputeBudget111111111111111111111111111111",
]

[blocks]
account_include_max = 3
include_accounts = false
include_entries = false
include_transactions = true
account_include_reject = [
  "11111111111111111111111111111111",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  "ComputeBudget111111111111111111111111111111",
]

[blocks_meta]
max = 10

[entry]
max = 10

[transactions_status]
account_include_max = 3
account_exclude_max = 3
account_required_max = 3
account_include_reject = [
  "11111111111111111111111111111111",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  "ComputeBudget111111111111111111111111111111",
]
```

# Performance / Latency Plan

Цель: максимальная пропускная способность и минимальная задержка доставки
Yellowstone gRPC updates от upstream до клиента.

## P0: Измерить базовую задержку

- Добавить benchmark/trace точки для пути upstream read -> downstream write.
- Снимать p50/p95/p99/p999 latency при реальном message rate.
- Отдельно измерять:
  - без subscription updates после старта;
  - с частыми subscription updates;
  - с включенным и выключенным `subscriptions_log`;
  - с разным числом клиентов.

Без этого нельзя честно сказать, какая оптимизация даст максимум.

## P1: Убрать лишние аллокации из validation hot path

Текущие кандидаты:

- `src/proxy.rs`: копия protobuf frame в `proto_buf = ...to_vec()`.
- `src/protobuf.rs`: `extract_map_values_strict()` возвращает `Vec<Vec<u8>>`.
- `src/protobuf.rs`: `count_repeated_strings_strict()` создает `Vec<String>`.
- `src/validator.rs`: один `SubscribeRequest` сканируется много раз по разным field numbers.

План:

- Переписать validator на zero-copy по `&[u8]`.
- Возвращать slices, а не owned `Vec<u8>`.
- Проверять reject sets через `&str`, не создавая `String`.
- По возможности сделать один проход по top-level protobuf fields.

Ожидаемый эффект: меньше CPU, меньше pressure на allocator, меньше задержка во время
initial Subscribe и subscription update frames.

## P1: Low-latency режим для H2 upstream -> downstream pipe

Текущий кандидат:

- `pingora/pingora-proxy/src/proxy_h2.rs`: upstream tasks дренируются пачкой до
  `TASK_BUFFER_SIZE`, затем пишутся downstream через `write_response_tasks()`.

План:

- Для gRPC Subscribe добавить low-latency режим:
  - писать первый upstream body task downstream сразу;
  - не ждать накопления пачки, если это streaming DATA frame;
  - оставить batching как throughput режим для обычного HTTP.

Ожидаемый эффект: ниже tail latency доставки отдельных updates клиенту.

## P1: Почистить evict registry

Текущий кандидат:

- `src/proxy.rs`: `evict_registry` хранит `Weak`, но чистит dead refs только
  когда удален token.

План:

- Чистить dead `Weak` при `register_evict_flag()`.
- Или заменить registry на handle с cleanup-on-drop.

Ожидаемый эффект: стабильная память и меньше lock/scan work при reconnect churn.

## P1: Rate-limit reject logs

Текущий кандидат:

- `src/proxy.rs`: missing token / unknown token / validation reject пишутся через
  `warn!` без throttling.

План:

- Для массовых отказов использовать throttled warn + debug.
- Не логировать полный token.
- Добавить глобальные счетчики, если нужны метрики.

Ожидаемый эффект: защита hot path от log I/O/CPU под атакой или misconfigured client.

## P2: Ограничить размер Bearer token

План:

- Текущая защитная граница - 512 байт в rules loader и request path.
- При необходимости вынести `max_token_len` в config, например 128 или 256 байт.
- Отказывать слишком длинным токенам до lookup/inflight/registry.

Ожидаемый эффект: меньше возможностей CPU/memory abuse через длинные header values.

## P2: Сделать subscription audit дешевле

Текущий кандидат:

- `src/sub_log.rs`: audit log повторно парсит protobuf и сериализует JSON в request
  hot path.

План:

- Для lowest latency рекомендовать отключать `subscriptions_log`.
- Если audit нужен, переиспользовать summary из validator вместо повторного parse.
- Рассмотреть compact binary/CSV line вместо JSON, если нагрузка высокая.

## P2: Конфигурационные knobs

Проверить и, если нужно, вынести в `config.toml`:

- upstream `max_h2_streams` оставить `1` по умолчанию для Subscribe latency;
- upstream H2 ping interval;
- downstream H2 options/window sizes;
- TCP recv/send buffer;
- DSCP/TOS для latency-sensitive трафика.

Изменять только после замеров, потому что часть настроек улучшает throughput, но может
ухудшить latency или fairness.

## Verification

После каждого изменения:

- `cargo fmt`
- `cargo test`
- `cargo build --release`
- latency benchmark до/после с одинаковым traffic profile
- проверить p99/p999, а не только average

# Code Review: solana-grpc-proxy-v2

## Context

Запрошен ревью опытного Rust-инженера: найти технический долг, долги по
безопасности, оценить работу под 100–150 клиентами. Проект — Pingora-based
gRPC-прокси для Solana Yellowstone с per-IP TOML-правилами, hot-reload
(`notify` + polling + SIGHUP), валидацией SubscribeRequest через ручной
protobuf-парсер, per-stream churn-лимитами и эвикцией активных стримов
при удалении правил.

Репозиторий изучен полностью: [src/main.rs](d:/Proj/solana-grpc-proxy-v2/src/main.rs),
[src/proxy.rs](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs),
[src/config.rs](d:/Proj/solana-grpc-proxy-v2/src/config.rs),
[src/rules.rs](d:/Proj/solana-grpc-proxy-v2/src/rules.rs),
[src/validator.rs](d:/Proj/solana-grpc-proxy-v2/src/validator.rs),
[src/protobuf.rs](d:/Proj/solana-grpc-proxy-v2/src/protobuf.rs),
[src/grpc.rs](d:/Proj/solana-grpc-proxy-v2/src/grpc.rs),
[src/watcher.rs](d:/Proj/solana-grpc-proxy-v2/src/watcher.rs),
[src/metrics_service.rs](d:/Proj/solana-grpc-proxy-v2/src/metrics_service.rs),
патчи [patches/](d:/Proj/solana-grpc-proxy-v2/patches/), attack-тесты
[tests/attack_tests/src/main.rs](d:/Proj/solana-grpc-proxy-v2/tests/attack_tests/src/main.rs).

Общее впечатление — код аккуратный, хорошо прокомментирован, есть patched
pingora с точечными хуками. Архитектура адекватная. Ниже перечислены места,
где я бы попросил автора доработать перед продом.

---

## 1. БЕЗОПАСНОСТЬ

### 1.1 [CRITICAL] Безусловное доверие X-Forwarded-For / X-Real-IP
[src/proxy.rs:240-263](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L240-L263)

```rust
fn get_client_ip(session: &Session) -> String {
    // 1) СНАЧАЛА заголовок XFF — подделывается клиентом тривиально
    if let Some(xff) = headers.get("x-forwarded-for") { ... return ...; }
    // 2) Потом X-Real-IP — тоже подделывается
    if let Some(xri) = headers.get("x-real-ip") { ... return ...; }
    // 3) И ТОЛЬКО если заголовков нет — реальный peer
    if let Some(addr) = session.client_addr() { ... }
}
```

Поскольку имя rules-файла == client IP, а отсутствие файла = REJECT, **весь
механизм авторизации** держится на том, что клиент сам напишет в HTTP-заголовке.
Атака тривиальна:

```bash
# Реальный IP атакующего 1.2.3.4 (rules/1.2.3.4.toml отсутствует → должен быть rejected)
grpcurl -H "x-forwarded-for: 10.0.0.5" -plaintext <proxy>:10000 geyser.Geyser/Subscribe
# proxy берёт "10.0.0.5" из заголовка, находит rules/10.0.0.5.toml, пропускает запрос.
```

**Подтверждённое решение (proxy стоит в Интернете напрямую):**
удалить чтение заголовков полностью. Авторизация только по реальному
peer-адресу TCP:

```rust
fn get_client_ip(session: &Session) -> String {
    if let Some(SocketAddr::Inet(a)) = session.client_addr() {
        return a.ip().to_string();
    }
    String::new()
}
```

Это 1 изменение в [src/proxy.rs](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs) —
убрать блоки для `x-forwarded-for` и `x-real-ip`. После этого IP = реальный
peer, подделать можно только через IP-spoofing на сетевом уровне (что требует
контроля маршрутизатора и ломается первым же обратным пакетом). В README
добавить явный warning: "designed to be exposed directly; DO NOT place behind
a reverse proxy that rewrites the source IP".

### 1.2 [HIGH] Нет нормализации IP → обход через формат
[src/proxy.rs:240-263](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L240-L263) + [src/rules.rs:165](d:/Proj/solana-grpc-proxy-v2/src/rules.rs#L165)

Ключ rules-map — `stem` имени файла (строка) и строка из XFF/peer. Никакой
нормализации:
- `10.0.0.5` vs `10.00.00.5` (октеты с нулями);
- IPv6 `2001:db8::1` vs `[2001:db8::1]` (tonic/grpcurl порой добавляют
  скобки в XFF) vs `2001:0db8:0000:0000:0000:0000:0000:0001`;
- IPv6 scope-id `fe80::1%eth0`.

**Фикс**: в `get_client_ip` парсить через `std::net::IpAddr::from_str`,
сериализовать обратно в канонический вид, ключ = `IpAddr::to_string()`.
В `load_rules_from_dir` тот же парсер на `stem` — файлы с невалидным
именем пропускать с WARN.

### 1.3 Upstream без TLS — N/A
Upstream — собственный, в доверенной сети. Plain HTTP к нему приемлем.
Пункт снят.

### 1.4 [HIGH] Нет глобального rate-лимита на новые подключения
Есть только `max_connections` (concurrent inflight). Клиент с валидными
правилами может connect/disconnect 1000 rps, генерируя h2-stream-churn
к upstream и CPU-трафик на валидации. `pre_upstream_body_filter` сейчас
no-op ([proxy.rs:346-355](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L346-L355)),
значит **upstream TCP/H2 stream уже открыт** к моменту проверки тела
SubscribeRequest → даже для rejected-запроса upstream тратит ресурсы.

**Фикс**:
- per-IP rate limit на новые stream (`pingora_limits::rate::Rate`);
- глобальный `max_total_connections` в конфиге.

### 1.5 [HIGH] Silent fallback на default при неправильных TOML-типах
[src/rules.rs:58-83](d:/Proj/solana-grpc-proxy-v2/src/rules.rs#L58-L83)

```rust
fn sub_int(table: Option<&TomlTable>, key: &str, default: i64) -> i64 {
    table.and_then(|t| t.get(key))
         .and_then(|v| v.as_integer())
         .unwrap_or(default)  // <-- поле присутствует, но не integer → молча default
}
```

Админ пишет `account_max = "40"` (строкой вместо числом) — `as_integer()`
возвращает `None`, подставляется default=100. Админ уверен, что лимит
задан, на деле он в 2.5× больше. Это **silent security downgrade**.

**Фикс**: различать «поля нет» и «поле не того типа». Во втором случае —
WARN и использование default (или отказ от загрузки файла).

### 1.6 [MEDIUM] `.expect` на TLS cert/key → panic на misconfig
[src/main.rs:155-158](d:/Proj/solana-grpc-proxy-v2/src/main.rs#L155-L158)

```rust
let mut tls_settings = TlsSettings::intermediate(cert, key)
    .expect("failed to load TLS cert/key");
```

Опечатка в пути → паник и process exit на старте. Лучше — `eprintln!` +
`std::process::exit(1)` с читаемым сообщением (как делается для конфига).

### 1.7 [MEDIUM] Reject-логи: rate-limited WARN + DEBUG для шумных случаев
Каждый reject сейчас идёт WARN-ом (`tracing::warn!`). Под нагрузкой при
атаке «10k попыток/сек на spoofed IP» логи/journald заливаются. Но
полностью переводить в DEBUG нельзя — после решения §2.4 (только
глобальные метрики, без per-IP) админ теряет видимость **кто именно**
бьётся в прокси, а метрика `proxy_rejects_total{reason}` на инциденте
бесполезна — она показывает «было 1337 реджектов по permission_denied»,
не показывая IP.

**Нужен per-IP rate limit для WARN-ов**: «не более 1 WARN на IP+reason за
60s». Тогда:
- Под нормальной нагрузкой (<1 reject/s) — логи как сейчас.
- Под атакой — админ видит WARN-строку «IP X начал биться» один раз в
  минуту на reason, остальное молча идёт в `proxy_rejects_total`.

**Реализация:** небольшой модуль `src/log_throttle.rs` ~30 строк:
```rust
pub struct LogThrottle {
    last: dashmap::DashMap<(String /*ip*/, &'static str /*reason*/), Instant>,
    interval: Duration,
}
impl LogThrottle {
    pub fn should_log(&self, ip: &str, reason: &'static str) -> bool {
        let now = Instant::now();
        let key = (ip.to_string(), reason);
        match self.last.get(&key) {
            Some(t) if now.duration_since(*t) < self.interval => false,
            _ => { self.last.insert(key, now); true }
        }
    }
}
```
Периодически прунить записи старше `interval * 10` (в watcher-треде или
отдельным cold-тиком — у нас и так уже есть watcher).

**Места применения в [src/proxy.rs](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs)**:
| Строка | Reason | Уровень |
|---|---|---|
| L289 (no rules configured) | `permission_denied` | **WARN throttled** (важно — попытка неавторизованного) |
| L304 (too many concurrent) | `resource_exhausted_conn` | **WARN throttled** |
| L371 / L564 (rules revoked mid-stream) | `evicted` | **INFO** (явное админ-действие, не атака; редко) |
| L389 (rules gone mid-stream race) | `evicted_race` | **WARN throttled** |
| L417 (pending frame buffer exceeded) | `frame_too_large` | **WARN throttled** |
| L484 (grpc subscribe filter rejected) | `invalid_argument` | **WARN throttled** |
| L517 (churn limit) | `resource_exhausted_churn` | **WARN throttled** |

Всё вместе с §2.4 даёт полную картину:
- глобальные счётчики в `/metrics` — сколько реджектов какого типа;
- WARN-логи — **кто** их генерирует (rate-limited, без spam'а).

Оверхед: `DashMap::get` на reject-путях = ~50ns. Reject-пути cold, даже
под атакой — после первого WARN все остальные `should_log()` отвечают
`false` за 50ns без аллокаций.

### 1.8 [LOW] `send_grpc_error` errors silenced
[src/proxy.rs:228](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L228)

```rust
let _ = session.write_response_header(header, true).await;
```

Если клиент уже отключился — мы молчим. Для диагностики полезно хотя бы
TRACE-лог.

---

## 2. ТЕХНИЧЕСКИЙ ДОЛГ И ПРОИЗВОДИТЕЛЬНОСТЬ

### 2.1 [HIGH] `Mutex<EvictRegistry>` в hot-path + утечка памяти
[src/proxy.rs:119-125](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L119-L125), [L202-L205](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L202-L205)

Каждый новый `request_filter` берёт `Mutex`, пушит `Weak<AtomicBool>` в
`Vec`. Проблемы:

1. **Lock contention**: 100–150 клиентов переподключаются → сериализация
   на одном мьютексе. Заметно только при реконнект-штормах, но легко
   пофиксить.
2. **Утечка**: `Vec<Weak<AtomicBool>>` никогда не чистится, **если правило
   для IP не удалялось**. Очистка `reg.retain(...)` на строке
   [src/proxy.rs:202](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L202)
   выполняется только внутри `if !removed_ips.is_empty()`. Для стабильного
   конфига + 150 клиентов × 100 реконнектов в час × 24ч = **360 000
   висящих Weak** на один IP за сутки. Arc декрементится корректно, память
   под сам `AtomicBool` освободится, но `Weak<T>` тоже занимает место
   + индирекция в `Vec` растёт.

**Фикс**:
- `DashMap<String, Vec<Weak<AtomicBool>>>` или sharded-lock вместо `Mutex`;
- прунить Weaks при каждой вставке (дёшево: `flags.retain(|w| w.strong_count() > 0)` перед push — раз в N вставок, или при `len() > threshold`);
- **или** убрать registry вообще: хранить `ArcSwap<RulesMap>` + версия,
  сессия на каждом frame сравнивает свою версию с текущей; при миссе
  своего IP в мапе — evict. Это упростит код и выкинет мьютекс.

### 2.2 [MEDIUM] `pre_upstream_body_filter` — no-op, upstream тратится впустую
[src/proxy.rs:334-355](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L334-L355) + [patches/02](d:/Proj/solana-grpc-proxy-v2/patches/02-proxy-h2-hooks.patch)

Хук вставлен, но отключён из-за поломки tonic-стримов при `read_request_body`
с timeout. Сейчас:

- upstream TCP+H2 уже открыт, stream создан;
- клиент шлёт SubscribeRequest → валидация в `request_body_filter`;
- reject → RST_STREAM в upstream (патч 02 корректно отправляет).

Под 100–150 клиентов с reject-рейтом 10% это нормально. Но при
DoS-сценарии (валидный IP, rejected accounts в каждом запросе) upstream
получает stream-шторм. Если найти способ валидировать первый фрейм **без**
блокировки h2::RecvStream — сэкономим ресурсы upstream. Это нетривиальная
задача для следующей итерации, пока — документировать ограничение.

### 2.3 [MEDIUM] Аллокации в protobuf-парсере
[src/protobuf.rs:83-93](d:/Proj/solana-grpc-proxy-v2/src/protobuf.rs#L83-L93)

```rust
pub fn extract_map_values(buf: &[u8], map_field: u32) -> Vec<Vec<u8>> {
    extract_len_fields(buf, map_field)
        .into_iter()
        .filter_map(|entry| {
            extract_len_fields(entry, 2).into_iter().next().map(|v| v.to_vec())
        })
        .collect()
}
```

Возвращает `Vec<Vec<u8>>` с полными копиями. Потом в
[src/validator.rs:38](d:/Proj/solana-grpc-proxy-v2/src/validator.rs#L38)
итерируемся `for filter_buf in &extract_map_values(...)`. Можно вернуть
`Vec<&[u8]>` — убрать все `.to_vec()`. Аналогично
[src/proxy.rs:460](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L460)
`let proto_buf = ctx.pending_frame[5..total_frame_size].to_vec();` —
валидатор прекрасно работает по `&[u8]`, копия не нужна.

На 150 клиентов с churn=20/окно × 10 map-entries это 30k лишних аллок/сек
в пике. Не катастрофа, но даровое улучшение.

### 2.4 [MEDIUM] Минимальный набор глобальных метрик (без per-IP)
[src/metrics_service.rs](d:/Proj/solana-grpc-proxy-v2/src/metrics_service.rs)

`/metrics` сейчас отдаёт только `proxy_info{version,build}`. Нужны базовые
глобальные счётчики, без разбивки по IP — чтобы видеть "сколько подключено"
и "сколько реджектов" под нагрузкой. Минимальный набор:

```
# Сколько активных Subscribe-стримов прямо сейчас
proxy_connections_active (gauge)

# Сколько стримов создано с момента запуска
proxy_connections_total (counter)

# Сколько реджектов было с разбивкой по причине (низкая кардинальность: 4 значения)
proxy_rejects_total{reason="permission_denied|resource_exhausted|invalid_argument|internal"} (counter)

# Сколько раз перезагружались правила и чем закончилось
proxy_rules_reload_total{result="ok|nochange|err"} (counter)

# Сколько активных сессий было принудительно выкинуто из-за удаления rules-файла
proxy_evictions_total (counter)
```

**Реализация — без hot-path оверхеда.** Все счётчики инкрементируются
только на cold путях:

| Место | Частота вызова | Что инкрементируется |
|---|---|---|
| `request_filter` ([proxy.rs:273](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L273)) | 1× на новый стрим (<1/s/клиент) | `connections_total`, `connections_active.inc()` |
| `reject_body` ([proxy.rs:220](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L220)) + reject-места в `request_filter` | Только на реджектах | `rejects_total{reason}` |
| `ProxyHttp::logging()` hook ([pingora-proxy/src/proxy_trait.rs:459](d:/Proj/solana-grpc-proxy-v2/pingora/pingora-proxy/src/proxy_trait.rs#L459)) | 1× на завершении стрима | `connections_active.dec()` |
| watcher-тред ([watcher.rs:84](d:/Proj/solana-grpc-proxy-v2/src/watcher.rs#L84)) | 1× на событие/tick | `rules_reload_total{result}` |
| `reload_rules` ([proxy.rs:189](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L189)) | Только при удалении rules-файла | `evictions_total` (по количеству выкинутых) |

`response_body_filter` (hot, 10k msg/sec на стрим) **не трогаем**.

**Технически**: использовать `prometheus` crate (он уже в дерево Pingora
притащен). Глобальные `Lazy<IntGauge>` / `Lazy<IntCounterVec>` через
`once_cell` или `lazy_static!`. На скрапе `/metrics` — переключить
[src/metrics_service.rs](d:/Proj/solana-grpc-proxy-v2/src/metrics_service.rs)
с текущего ручного const &str на готовый `pingora::apps::PrometheusHttpApp`
(или оставить свой handler и вызвать `prometheus::gather()` + `TextEncoder`).

**Оверхед**: 1 atomic-инструкция (~5–15ns) на cold path. На 150 клиентов с
реконнектом раз в минуту это ~2.5 inc/sec — не измеряется вообще.

Низкая кардинальность (4 reason, 3 result, остальное без labels) — прод
Prometheus не задохнётся от scrape.

### 2.5 [MEDIUM] `#[allow(dead_code)]` на `Config` маскирует регрессии
[src/config.rs:8](d:/Proj/solana-grpc-proxy-v2/src/config.rs#L8)

Подавляет warnings, но также может скрыть поле, которое реально нигде не
читается (регрессия логики). Убрать allow, прогнать `cargo check`,
обработать конкретные `#[allow(dead_code)]` на реально неиспользуемые
поля.

### 2.6 [LOW] Backpressure: `pending_frame` не ограничен скоростью
[src/proxy.rs:416](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L416)

`MAX_BODY_SIZE * 4 = 256KB` — ок по объёму. Но клиент может слать 64KB
фреймы 1000/sec, каждый = парсинг + валидация. Churn-лимит ограничивает
**количество SubscribeRequest**, не байтовый трафик. Мелкая щель — если
rules отключили churn (`max_updates=0`), клиент может насыпать мусор
«менее 5 байт заголовка, не парсится как фрейм» и проксить буфер до
256KB. Но там уже сработает limit. Приоритет низкий.

### 2.7 [LOW] `FilterRules` сравнение через derived `PartialEq`
[src/rules.rs:10-52](d:/Proj/solana-grpc-proxy-v2/src/rules.rs#L10-L52)

Работает, но внутри `HashSet<String>`. На 150 IP × HashSet с сотнями строк
равенство считается честно. На каждом tick polling (30s) × 150 IP это
~десятки тысяч сравнений строк. Не критично. Можно кэшировать hash
(например, xxhash) по файлу — но это уже оверинжиниринг для 30s тика.

### 2.8 [LOW] Нет hot-reload главного конфига
Ожидаемое ограничение, но стоит зафиксировать: изменение `listen`,
`upstream`, `log_level` требует рестарта. Zero-downtime upgrade через
`--upgrade` + SIGQUIT частично решает (для upstream, listen).

### 2.9 [LOW] Сборка `proto_buf` и `pending_frame` — нет `BytesMut::split_to`
Цикл парсера использует `ctx.pending_frame.split_to(total_frame_size)`
(корректно), но перед этим уже скопировал срез `[5..total]` в `Vec`
(см. 2.3). Рефакторинг: парсить ровно над `&ctx.pending_frame[..]` без
копий, затем `split_to`.

### 2.10 [LOW] `pingora` как git-submodule + patches/apply.sh
Стратегия понятна (нужны форки `proxy_h2.rs`, `pre_upstream_body_filter`
в trait). Но это долгосрочный долг: при обновлении pingora патчи могут
конфликтовать. Стоит:
- прописать в README конкретную версию pingora (commit hash);
- CI-шаг `./patches/apply.sh --check` должен падать на конфликте;
- рассмотреть upstream-PR в pingora на `pre_upstream_body_filter` (их
  команда обычно принимает hook-расширения).

---

## 3. АНАЛИЗ ПОД НАГРУЗКОЙ 100–150 КЛИЕНТОВ

### 3.1 Модель нагрузки (предположения)
- 100–150 одновременных Subscribe-стримов, по 1–3 с IP.
- Yellowstone firehose: upstream шлёт 1–10k msg/sec на стрим (крупные
  блоки).
- Клиент изредка апдейтит фильтр (`churn_max=20` / окно 10s → обычно
  <1/sec).
- Реконнекты при сетевых глитчах: редкие, но кластерами.

### 3.2 Что ок
- `ArcSwap<RulesMap>` — lock-free read на hot-path
  ([src/proxy.rs:113](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L113)).
  Hazard pointers, O(1) без contention. Правильный выбор.
- `Inflight` из `pingora-limits` — внутри sharded, ок.
- Валидация выполняется только на request-стороне — upstream-трафик
  (основной объём: downstream из Yellowstone к клиенту) проходит без
  парсинга. `response_body_filter` только читает `AtomicBool` — дешёвый.
- Watcher-поток отдельный, не блокирует запросы.
- Память: ~256KB pending_frame × 150 = ~38MB, плюс Pingora overhead
  (~50–100KB/stream) = ~15MB. Итого hot-memory < 100MB. Комфортно.

### 3.3 Что не ок

#### 3.3.1 [HIGH] `max_h2_streams = 1` на upstream — 1 TCP per Subscribe-stream

Главное: проверил исходники Pingora submodule. В
[pingora-core/src/upstreams/peer.rs:496](d:/Proj/solana-grpc-proxy-v2/pingora/pingora-core/src/upstreams/peer.rs#L496)
**дефолт `max_h2_streams = 1`**. В вашем
[proxy.rs:583-597](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L583-L597)
это значение **не переопределено**:

```rust
async fn upstream_peer(...) -> Result<Box<HttpPeer>> {
    let mut peer = HttpPeer::new(&self.config.upstream, false, String::new());
    peer.options.alpn = ALPN::H2;
    // ... idle_timeout, connection_timeout, но max_h2_streams НЕ трогаем
}
```

**Реальное поведение под 150 клиентов:**
- 150 downstream Subscribe = **150 отдельных TCP-коннектов** к Yellowstone.
- Каждый коннект несёт ровно 1 h2 stream. Мультиплексирования нет.
- Connection pool Pingora ([pingora-core/src/connectors/http/v2.rs:133-136](d:/Proj/solana-grpc-proxy-v2/pingora/pingora-core/src/connectors/http/v2.rs#L133-L136)):
  как только current_streams >= max_streams (=1), для следующего
  stream-а открывается **новый TCP**. Для Subscribe-стримов, которые
  живут бесконечно, pool-reuse не помогает — старый TCP никогда не
  освобождается.

**Это не баг Pingora** — такой дефолт оправдан для bulk-стримов,
потому что multiplexing через один TCP даёт head-of-line blocking:
один медленный стрим тормозит весь TCP-пакет через congestion control.
Для Yellowstone firehose отдельные TCP — это плюс (свои congestion
windows, нет HOL).

**Но практические последствия:**
1. **Yellowstone получает 150 TCP-коннектов**, а не 1–2 с мультиплексом.
   Убедиться, что на стороне Yellowstone не выставлено `ulimit -n` в
   пределах ~200, иначе после 100–150 клиентов — отказы на accept.
2. **Reconnect-шторм**: если 150 клиентов реконнектятся одновременно
   (например, пересборка deploy или network blip) → 150 свежих
   TCP+h2 handshake к Yellowstone за секунды. Это видно в accept queue
   upstream-а; при tuned-ядре Linux с дефолтным `somaxconn=4096` — ок,
   но **без tuning** (`net.core.somaxconn`, `tcp_max_syn_backlog`) могут
   быть SYN-drops.
3. **Latency на новый стрим** ≈ TCP RTT + TLS (если бы была) + h2
   handshake ≈ 50–150ms в LAN. Клиент видит это как "первый msg
   пришёл не сразу". На стабильных подключениях это амортизируется,
   на реконнектах — заметно.
4. **Память** ок: ~50KB Pingora overhead × 150 = ~7.5MB, проблем нет.

**Решение (если хотим мультиплексирование):** выставить
`peer.options.max_h2_streams = 100` (или 256 — дефолт h2 spec'а для
сервера). Тогда 150 клиентов уместятся в 2 TCP-соединения к Yellowstone,
handshake-ы редкие. **Но** это вводит HOL-blocking — если один стрим
flow-control-запнётся, тормозит все остальные на том же TCP.

**Рекомендация:** оставить 1 TCP per stream (дефолт ок для firehose),
НО:
- проверить на проде `ss -tan | grep :<upstream_port> | wc -l` под
  нагрузкой — убедиться, что это действительно ~150, а не
  непредвиденный thrashing;
- вывести в конфиг `upstream_max_h2_streams` с дефолтом 1, чтобы
  админ мог пережать при необходимости;
- **обязательно** настроить `h2_ping_interval` (см. 3.3.2 ниже), иначе
  зависшие TCP не детектятся.

#### 3.3.2 [MEDIUM] `h2_ping_interval` = None по умолчанию

[pingora-core/src/upstreams/peer.rs:489](d:/Proj/solana-grpc-proxy-v2/pingora/pingora-core/src/upstreams/peer.rs#L489):
`h2_ping_interval: None`. У вас в
[proxy.rs](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs)
это поле не выставлено → **upstream h2 pings выключены**.

Следствие: если TCP-коннект к Yellowstone тихо умер (NAT-timeout,
оборванный VIF, «zombie connection» после iptables-reject) — Pingora
не узнает, пока не попробует что-то записать. `idle_timeout = 30m` —
это таймаут по тишине, а не active probe. Для long-lived Subscribe
стримов это 30 минут возможной невидимости смерти upstream.

**Фикс**: в конфиге `upstream_h2_ping_interval = "10s"`, прокинуть в
`peer.options.h2_ping_interval`. На стороне Yellowstone ответ на PING
фрейм — автоматический (h2-слой).

#### 3.3.3 [MEDIUM] Evict-registry Mutex contention

Под 150 × N переподключений/сек — сериализация на одном мьютексе.
Измеримо под микробенчем. Детали и фикс — см. §2.1.

#### 3.3.4 [LOW] `reload_rules` — blocking work в watcher-треде

`load_rules_from_dir` на 150 файлах (~1KB каждый) + парсинг TOML +
построение HashSet — оценочно 50–200ms в watcher-потоке. Запросы не
блокируются (ArcSwap), но если в директории окажется 1500 файлов (кто-то
заспамил, например битый скрипт развёртывания) — reload займёт
секунду-две. Добавить WARN, если reload занял >100ms.

#### 3.3.5 [LOW] Логи при частых реджектах

На 150 клиентах с частыми reject'ами — десятки WARN/sec. Переведены
в DEBUG — см. §1.7.

### 3.4 Latency budget (оценочно, x86_64)
Per-SubscribeRequest-frame:
- `pending_frame.extend_from_slice`: ~50–200ns
- парсинг varint’ов + валидатор: ~1–5µs (O(fields × map_entries))
- `ArcSwap::load` + `HashMap::get(ip)`: ~100ns
- `AtomicBool::load(Acquire)`: ~5ns

Итого на frame ~2–10µs — незаметно на фоне h2-overhead (десятки µs).
Под 150 клиентов × 1 SubscribeRequest/sec = 1.5ms суммарного CPU.
**Bottleneck: не валидатор, а upstream connection management.**

### 3.5 Рекомендации под нагрузку
1. **Знать, что upstream = 1 TCP на Subscribe-stream** (см. §3.3.1). Под
   150 клиентов это 150 TCP. Убедиться, что ulimit и Yellowstone к этому
   готовы.
2. **Включить h2-пинги к upstream** (см. §3.3.2) — `h2_ping_interval =
   "10s"`, иначе зависшие TCP невидимы до 30 минут.
3. Нагрузочный тест: 150 клиентов, каждый с `max_updates=20`/10s,
   реалистичная firehose-нагрузка сверху. Смотреть: CPU, RSS, p99 latency
   upstream→client, количество TCP к upstream (`ss -tan | grep :<port> |
   wc -l`).
4. Добавить prometheus-метрики (§2.4) — без них под нагрузкой работать
   слепо.

---

## 4. ПРИОРИТИЗИРОВАННЫЙ ПЛАН ИСПРАВЛЕНИЙ

### Must-fix до прода (P0)
1. **§1.1** Удалить чтение `X-Forwarded-For` и `X-Real-IP` из `get_client_ip`,
   авторизация только по `session.client_addr()`. README — warning про прямое
   выставление в Интернет.
2. **§1.2** Нормализация IP (peer и stem файла) через `IpAddr`.
3. **§1.5** TOML-валидация: ловить type mismatch, не молчать.
4. **§2.4** Глобальные Prometheus-метрики на cold path (connections, rejects,
   reloads, evictions).
5. **§3.3.2** Включить h2-пинги к upstream (`h2_ping_interval`) — иначе
   зависшие TCP до 30 минут не детектятся. В конфиг
   `upstream_h2_ping_interval = "10s"`, прокинуть в
   [proxy.rs:583-597](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L583-L597).

### Ближайший спринт (P1)
6. **§1.4** Per-IP rate limit на новые подключения + `max_total_connections`.
7. **§2.1** Убрать `Mutex<EvictRegistry>` (DashMap или версионирование
   правил вместо реестра). Попутно — прунинг Weak’ов.
8. **§1.6** Заменить `.expect` на TLS cert/key → graceful exit.
9. **§3.3.1** Вывести в конфиг `upstream_max_h2_streams` (дефолт 1,
   сохранить текущее поведение) + задокументировать в README, что
   150 клиентов = 150 TCP к upstream, требования к ulimit/somaxconn.

### Техдолг (P2)
10. **§2.3** Убрать лишние `.to_vec()` в `protobuf.rs` / `proxy.rs`.
11. **§2.5** Убрать `#[allow(dead_code)]` с Config.
12. **§2.10** Зафиксировать commit hash pingora в README, CI `apply.sh --check`.
13. **§1.7** Reject-логи: per-IP rate-limited WARN (1 на IP+reason в 60s)
    через небольшой `LogThrottle` на `DashMap`; evict-из-реестра = INFO.
    Глобальные метрики в `/metrics` + per-IP видимость через rate-limited
    логи = полная картина на инциденте.
14. **§3.3.4** В watcher-потоке — WARN, если `reload_rules` занял >100ms
    (индикатор разросшегося rules_dir).

### Опционально (P3)
15. **§2.2** Валидация первого фрейма до коннекта к upstream (требует
    исследования h2::RecvStream).
16. **§2.8** Hot-reload главного конфига.

---

## 5. КРИТИЧНЫЕ ФАЙЛЫ ДЛЯ ИЗМЕНЕНИЙ

| Файл | Секции ревью |
|---|---|
| [src/proxy.rs](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs) | 1.1, 1.2, 1.4, 1.8, 2.1, 2.2, 2.3, 2.6; **[L583-L597](d:/Proj/solana-grpc-proxy-v2/src/proxy.rs#L583-L597) — 3.3.1 (`max_h2_streams`), 3.3.2 (`h2_ping_interval`)** |
| [src/config.rs](d:/Proj/solana-grpc-proxy-v2/src/config.rs) | 1.4, 2.5, 2.8, **3.3.1 (`upstream_max_h2_streams`), 3.3.2 (`upstream_h2_ping_interval`)** |
| [src/rules.rs](d:/Proj/solana-grpc-proxy-v2/src/rules.rs) | 1.2, 1.5, 2.7 |
| [src/protobuf.rs](d:/Proj/solana-grpc-proxy-v2/src/protobuf.rs) | 2.3 |
| [src/validator.rs](d:/Proj/solana-grpc-proxy-v2/src/validator.rs) | 2.3 |
| [src/metrics_service.rs](d:/Proj/solana-grpc-proxy-v2/src/metrics_service.rs) | 2.4 |
| [src/watcher.rs](d:/Proj/solana-grpc-proxy-v2/src/watcher.rs) | 3.3.4 |
| [src/main.rs](d:/Proj/solana-grpc-proxy-v2/src/main.rs) | 1.6 |
| README.md / config.toml | 1.1 (warning: deploy directly, not behind LB); **3.3.1 (ulimit/somaxconn requirements: 150 TCP к upstream)** |

---

## 6. ВЕРИФИКАЦИЯ

Ревью — read-only, кода не меняет. Чтобы проверить выводы:

1. **XFF-spoof (§1.1)**: с тестовой машины
   ```bash
   grpcurl -H "x-forwarded-for: <authorized-ip>" -plaintext \
     -d '...' <proxy>:10000 geyser.Geyser/Subscribe
   ```
   Ожидание: запрос пройдёт с правилами `<authorized-ip>`. Это и есть
   уязвимость.

2. **IPv6-нормализация (§1.2)**: два клиента с `::1` и `0000:0000::1` —
   один попадёт в rules, другой нет.

3. **Silent TOML default (§1.5)**: в rules-файл положить
   `account_max = "40"`. Через `/metrics` (после добавления счётчиков)
   или через отправку 100 аккаунтов — увидеть, что лимит = 100
   (default), а не 40.

4. **Evict-registry growth (§2.1)**: 150 клиентов × 100 реконнектов,
   после — heap profile / `rg -c "push" src/proxy.rs`, оценить рост
   `EvictRegistry`.

5. **Upstream pooling (§3.3)**: под 150 стримов запустить, проверить
   количество TCP к upstream: `ss -tan | grep :11000 | wc -l`.

6. **Нагрузочный тест**: расширить [tests/attack_tests](d:/Proj/solana-grpc-proxy-v2/tests/attack_tests/)
   сценарием `tokio::spawn × 150` + realistic firehose через локальный
   mock-Yellowstone, собрать p50/p99 latency, CPU, RSS.

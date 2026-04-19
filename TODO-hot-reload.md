# TODO: улучшить hot-reload конфига до уровня solana-rpc-proxy-app

Текущая реализация обновления правил в [src/proxy.rs](src/proxy.rs)
(`maybe_reload` на строках 88-113, вызывается из `request_filter`
на строке 197) проста, но уступает реализации в соседнем проекте
`D:\Proj\solana-rpc-proxy-app`. Ниже план миграции.

## Что есть сейчас (v2)

- `RwLock<HashMap<String, Arc<FilterRules>>>` для правил (см.
  [src/proxy.rs:62](src/proxy.rs#L62)).
- `AtomicU64 last_reload` ([src/proxy.rs:65](src/proxy.rs#L65)) +
  CAS, чтобы один из множества потоков раз в `reload_interval`
  (30 с по умолчанию) перечитал директорию.
- `maybe_reload()` дёргается **на каждом запросе**
  ([src/proxy.rs:197](src/proxy.rs#L197)) — atomic load + compare.
- При ошибке парсинга — откат timestamp'а и retry через полный
  интервал ([src/proxy.rs:109](src/proxy.rs#L109)).
- Нет уведомлений от ФС, нет CLI/SIGHUP-триггера.

## Что предлагается (по аналогии с solana-rpc-proxy-app)

1. **Заменить `RwLock<HashMap<..>>` на `ArcSwap<HashMap<..>>`**
   - Lock-free чтения (hazard pointers) вместо `RwLock::read()`,
     который под нагрузкой конфликтует с `write()` во время reload.
   - Crate: `arc-swap = "1"`.
   - В `request_filter` замена `self.rules.read().unwrap().get(ip)`
     на `self.rules.load().get(ip)`. Возвращаемый `Guard` живёт
     до конца use-site — срок жизни ссылки на `FilterRules`
     безопасен без явных `Arc::clone`.

2. **Добавить событийный watcher на `rules_dir` через `notify`**
   - Crate: `notify = "6"`.
   - Отдельный OS-поток (`std::thread::Builder::new().name("rules-watcher")`),
     подписка `watcher.watch(&rules_dir, RecursiveMode::NonRecursive)`.
   - **Debounce 300 ms**: после первого события продолжать
     `rx.recv_timeout(remaining)` до тишины — редакторы дают
     2-5 событий за rename/replace.
   - Реакция на изменение — обычно < 300 ms вместо до 30 с.

3. **Оставить polling как страховку (hybrid)**
   - Главный цикл: `rx.recv_timeout(POLL_INTERVAL)` (например, 60 с).
   - `Ok` → event-driven reload, `Timeout` → принудительный reload.
   - Нужно для сетевых ФС (NFS / SMB / WSL-кросс-маунт) — они
     часто не форвардят inotify/ReadDirectoryChangesW.
   - `maybe_reload()` из hot-path запросов уйдёт — нагрузку несёт
     watcher-поток, `request_filter` только читает.

4. **Избежать лишних swap'ов**
   - Добавить `#[derive(PartialEq, Eq)]` на `FilterRules` и вложенные
     структуры (`AccountsLimits`, `TransactionsLimits`, `BlocksLimits`,
     `ChurnLimits`) в [src/rules.rs](src/rules.rs).
   - Перед `ArcSwap::store` сравнивать `new_map == **target.load()`.
     Если ничего не поменялось — не свапать. Polling раз в 60 с
     становится бесплатным на стабильном конфиге.

5. **Логи: различать источник reload**
   - `hot-reload (event): N rules` — по событию.
   - `hot-reload (poll): N rules` — по таймеру.
   - `hot-reload: no change` — debug-уровень, видно только с
     `RUST_LOG=debug`.

6. **Поведение при битом TOML — сохранить текущее**
   - WARN в лог + старая карта остаётся. В отличие от текущего
     откат-timestamp'а, повторная попытка произойдёт сама
     при следующем событии или через 60 с — retry-логика
     упрощается до нуля.

## Референс

Реализация-образец: `D:\Proj\solana-rpc-proxy-app\src\watcher.rs`
(файл в соседнем репо). Основные точки:

- `spawn(dir, target)` — public API, поднимает поток.
- `run()` — главный цикл с `recv_timeout(POLL_INTERVAL)`.
- `drain_debounce()` — хелпер, вычерпывает очередь событий.
- `reload_if_changed(dir, target, source)` — единая функция
  reload для обоих путей (event / poll), сравнение через `PartialEq`.

## Ориентир по объёму изменений

- Новые зависимости: `arc-swap`, `notify`.
- Новый файл: `src/watcher.rs` (~100 строк).
- Правки в `src/proxy.rs`: убрать `last_reload`/`maybe_reload`,
  заменить `rules: RwLock<..>` на `rules: Arc<ArcSwap<..>>`,
  удалить вызов `maybe_reload()` из `request_filter`.
- Правки в `src/main.rs`: после `load_rules_from_dir` обернуть
  в `ArcSwap::from_pointee`, вызвать `watcher::spawn(dir.clone(), rules.clone())`.
- Правки в `src/rules.rs`: `#[derive(PartialEq, Eq)]` на
  структурах правил.
- Ожидаемый net diff: ~150 строк добавить, ~40 удалить.

## Что это даст

- Реакция на правку файла: **< 300 ms** вместо **до 30 с**.
- Из `request_filter` уходит atomic-load + compare —
  hot-path становится чище.
- Чтения правил становятся lock-free (`ArcSwap::load` vs
  `RwLock::read`) — исчезает редкое, но существующее окно
  когда параллельный `write()` может притормозить читателей.
- Retry-логика на битый TOML упрощается до «само пройдёт
  на следующем событии или через минуту».

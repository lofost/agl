# Release v9.1.0

// RU:
## Автономный гео-движок (GEO)
- Полная замена внешней утилиты `geoiplookup` собственным in-memory движком. Пакеты `geoip-bin` / `geoip-database` больше не требуются — страны, города и ASN определяет комплекс.
- Бинарный формат `TGEO v1`: плоские отсортированные диапазоны, поблочные CRC32, дедуплицированный пул строк в хвосте файла. Потоковая сборка со склейкой соседних диапазонов; сырые CSV на диск не пишутся.
- Боевые метрики: 7.77M диапазонов городов, 577K ASN, 711K стран, 257K строк пула, ~410 МБ база, ноль отбракованных строк.
- Два режима загрузки: демон ловушек держит только блок стран (~23 МБ, zero-alloc lookup), вотчер читает диапазоны через `pread` с опорой на page cache ОС (~2 МБ кучи). Измерено на хосте 1 ГБ: RSS тарпита 37 МБ, вотчера 35 МБ.
- Двухуровневая сверка целостности: первичный источник — digest GitHub API, официальный `.sha256` апстрима переведён в совещательный (протухшие хеши городских файлов подтверждены в бою). Staging-сборка → anomaly-guard (пустая база, скачок диапазонов ×2/÷2) → POSIX-подмена; любой сбой сохраняет прежнюю базу.
- Предохранители парсера недоверенных данных: потолок скачанного и распакованного объёма, лимит строк, порог битых строк (>1% — отказ), проверка сортированности, санация UTF-8, flock единственности обновления.
- Обновление по воле администратора: автообновление выключено по умолчанию. Тумблеры `geo_auto_update` / `geo_update_hour` и кнопка ручного обновления в TUI SETTINGS, CLI-флаг `--geo-update`, промпт первого запуска. Тяжёлая сборка изолирована в дочернем процессе, демоны подхватывают базу по mtime без рестарта.
- Доктрина «ленивого обогащения»: криминалистический лог сохранён (30 полей, формат неизменен). Имена стран — полные канонические формы легаси-словаря GeoIP Country Edition. Накопленная статистика и GeoPulse не расколоты, перетирать историю не требуется.

## Лицензирование
- Переход с Apache License 2.0 на **GNU AGPLv3**. Релизы до v9.1.0 включительно навсегда остаются под Apache 2.0; AGPLv3 действует начиная с этого релиза.
- Обновлён `NOTICE`: переходная оговорка, атрибуции DB-IP Lite (CC BY 4.0) и `origin-asn` (PDDL).
- Бинарник (`agl --info`) уже печатал `GNU AGPLv3` — расхождение с README устранено.

## Веб-панель
- Read-only доктрина: удалены все POST-маршруты (`api/rebuild`, `api/geo/update`). Из браузера доступны только `GET`. Это снимает целый класс атак при угоне сессии — всё управление только через TUI.
- Атрибуция DB-IP: в футере панели размещена ссылка «Геолокация IP — DB-IP» / «IP Geolocation by DB-IP» через i18n-словарь (ключ `FooterGeoAttribution`). Трёхколоночный футер: атрибуция слева, версия по центру.
- ИБ-заголовки на все ответы HTTPS-сервера: `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`. Закрыта утечка крипто-префикса через `meta-refresh` и внешние ссылки.
- Гейты `WebHttpsPanelActive` добавлены в `api/diag` и `api/geo-pulse`: при выключенной панели маршруты отдают 404 (fail-closed).
- Вычищен мёртвый JS-код: удалена функция `rebuildHistory()`, отправлявшая POST на несуществующий `api/rebuild`.
- Новый read-only эндпоинт `api/geo/status`: готовность базы, квитанция сборки, параметры автообновления.

## Терминальный интерфейс (TUI)
- Группа GEO в SETTINGS: тумблер `geo_auto_update` (0/1, стрелки ←/→), час ежедневной проверки `geo_update_hour` (0–23), кнопка `GEO: ОБНОВИТЬ БАЗУ СЕЙЧАС`. Запускает `agl --geo-update` в фоне, TUI не блокируется.
- Валидация часа: строгая граница 0–23 (ноль — легальный час, не порт).
- Разделитель группы SYSTEM переименован в «НАСТРОЙКИ УПРАВЛЕНИЯ АВТООБНОВЛЕНИЯМИ» / «AUTO-UPDATE MANAGEMENT SETTINGS» — единая группа для тумблеров сервера и гео-базы.

## Локализация (i18n)
- 19 ключей событий `geo.*` в словарях журнала (RU/EN): `base_missing`, `loaded`, `ready`, `update_start`, `update_skip`, `update_success`, `update_failed`, `update_busy`, `hash_mismatch`, `anomaly_reject`, `checksum_mismatch`, `checksum_unavailable`, `receipt_write_fail`, `worker_spawn`, `worker_spawn_fail`, `first_run_ok`, `first_run_fail`, `first_run_declined`, `base_reloaded`. Журнал заговорил локализованными описаниями вместо машинных кодов.
- Словарь веб-панели: ключи `FooterGeoAttribution` и `FooterGeoTitle` для атрибуции DB-IP.
- Группа GEO в TUI: `SettingsLabelGeoAutoUpdate`, `SettingsLabelGeoUpdateHour`, `SettingsLabelGeoUpdateNow`, `ViewSettingsGeoUpdateStarted`.
- i18n-гейт (`scripts/i18n_gate.sh`) зелёный: все поля есть в обоих словарях + фолбэки в `InitLanguage`.

## CLI
- Новый флаг `--geo-update`: oneshot-сборка гео-базы (скачивание → сверка хешей → потоковая сборка `geo.bin`). Вызывается планировщиком вотчера, кнопкой TUI или вручную.

## Критические исправления
- Утечка крипто-префикса: `<meta http-equiv="refresh">` на формах логина и канала спасения отправлял Referer на внешний домен. Закрыто заголовком `Referrer-Policy: no-referrer` на всех ответах сервера.
- Read-only доктрина: `POST /api/rebuild` из веб-панели противоречил принципу «из браузера только чтение». Удалён, история управляется декларативным тумблером `analytics_auto_rebuild` в TUI.
- Квитанция `geo_receipt.json` раздувалась до 13 КБ из-за сохранения digest всех ~130 ассетов релиза. Фильтр оставляет только 4 наших источника; квитанция нормализуется при следующей проверке (~800 байт).

## Структура директорий (новые пути)
- `/var/lib/amberguard/geo/geo.bin` — скомпилированная гео-база формата TGEO.
- `/var/lib/amberguard/geo/geo_receipt.json` — квитанция сборки: хеши источников, счётчики, время.
- `/var/run/amberguard/agl_geo_update.lock` — flock единственности обновления гео-базы.

// EN:
## Autonomous Geo Engine (GEO)
- Complete replacement of the external `geoiplookup` utility with an in-memory engine. The `geoip-bin` / `geoip-database` packages are no longer required — countries, cities, and ASN are resolved by the complex itself.
- `TGEO v1` binary format: flat sorted ranges, per-block CRC32, deduplicated string pool at file tail. Streaming build with adjacent-range merging; raw CSV never written to disk.
- Production metrics: 7.77M city ranges, 577K ASN, 711K country ranges, 257K pool strings, ~410 MB database, zero rejected rows.
- Two load modes: the trap daemon keeps only the country block in RAM (~23 MB, zero-alloc lookup), the watcher reads ranges via `pread` relying on the OS page cache (~2 MB heap). Measured on a 1 GB host: tarpit RSS 37 MB, watcher 35 MB.
- Two-level integrity verification: primary source is the GitHub API digest, upstream `.sha256` demoted to advisory (stale city-file hashes confirmed in production). Staging build → anomaly guard (empty base, ×2/÷2 range-count jump) → POSIX swap; any failure preserves the previous base.
- Untrusted-data parser safeguards: download and decompression caps, row-count limit, broken-row threshold (>1% → reject), sortedness validation, UTF-8 sanitization, single-flight flock for update uniqueness.
- Admin-driven updates: auto-update disabled by default. `geo_auto_update` / `geo_update_hour` toggles plus manual update button in TUI SETTINGS, `--geo-update` CLI flag, first-run prompt. Heavy build isolated in a child process, daemons pick up the new base by mtime without restart.
- "Lazy enrichment" doctrine: forensic log preserved (30 fields, format unchanged). Country names in full canonical forms of the legacy GeoIP Country Edition vocabulary. Accumulated statistics and GeoPulse remain unsplit, no history wipe required.

## Licensing
- Transition from Apache License 2.0 to **GNU AGPLv3**. Releases up to and including v9.1.0 remain under Apache 2.0 permanently; AGPLv3 applies starting from this release.
- Updated `NOTICE`: transition statement, attributions for DB-IP Lite (CC BY 4.0) and `origin-asn` (PDDL).
- Binary (`agl --info`) already printed `GNU AGPLv3` — discrepancy with README resolved.

## Web Panel
- Read-only doctrine: all POST routes removed (`api/rebuild`, `api/geo/update`). Browser access limited to GET only. Removes an entire class of attacks upon session hijacking — all management is TUI-only.
- DB-IP attribution: "IP Geolocation by DB-IP" link placed in the panel footer via i18n dictionary (`FooterGeoAttribution` key). Three-column footer: attribution left, version center.
- Security headers on all HTTPS server responses: `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`. Closed crypto-prefix leakage via `meta-refresh` and external links.
- `WebHttpsPanelActive` gates added to `api/diag` and `api/geo-pulse`: disabled panel routes return 404 (fail-closed).
- Purged dead JS code: removed `rebuildHistory()` function that POSTed to the non-existent `api/rebuild`.
- New read-only endpoint `api/geo/status`: database readiness, build receipt, auto-update parameters.

## Terminal UI (TUI)
- GEO group in SETTINGS: `geo_auto_update` toggle (0/1, ←/→ arrows), daily check hour `geo_update_hour` (0–23), `GEO: UPDATE DATABASE NOW` button. Spawns `agl --geo-update` in background, TUI non-blocking.
- Hour validation: strict 0–23 boundary (zero is a valid hour, not a port).
- SYSTEM group separator renamed to "AUTO-UPDATE MANAGEMENT SETTINGS" — unified group for server and geo-base toggles.

## Localization (i18n)
- 19 `geo.*` event keys in journal dictionaries (RU/EN): `base_missing`, `loaded`, `ready`, `update_start`, `update_skip`, `update_success`, `update_failed`, `update_busy`, `hash_mismatch`, `anomaly_reject`, `checksum_mismatch`, `checksum_unavailable`, `receipt_write_fail`, `worker_spawn`, `worker_spawn_fail`, `first_run_ok`, `first_run_fail`, `first_run_declined`, `base_reloaded`. Journal now speaks localized descriptions instead of machine codes.
- Web panel dictionary: `FooterGeoAttribution` and `FooterGeoTitle` keys for DB-IP attribution.
- GEO group in TUI: `SettingsLabelGeoAutoUpdate`, `SettingsLabelGeoUpdateHour`, `SettingsLabelGeoUpdateNow`, `ViewSettingsGeoUpdateStarted`.
- i18n gate (`scripts/i18n_gate.sh`) green: all fields present in both dictionaries + fallbacks in `InitLanguage`.

## CLI
- New `--geo-update` flag: oneshot geo database build (download → hash verification → streaming build of `geo.bin`). Called by the watcher scheduler, TUI button, or manually.

## Critical Bug Fixes
- Crypto-prefix leakage: `<meta http-equiv="refresh">` on login and rescue forms sent Referer to external domain. Closed with `Referrer-Policy: no-referrer` header on all server responses.
- Read-only doctrine: `POST /api/rebuild` from web panel violated the read-only principle. Removed; history management moved to the declarative `analytics_auto_rebuild` toggle in TUI.
- `geo_receipt.json` bloated to 13 KB by saving digests of all ~130 release assets. Filter keeps only our 4 sources; receipt self-normalizes on next check (~800 bytes).

## Directory Structure (new paths)
- `/var/lib/amberguard/geo/geo.bin` — compiled geo database in TGEO format.
- `/var/lib/amberguard/geo/geo_receipt.json` — build receipt: source hashes, counters, time.
- `/var/run/amberguard/agl_geo_update.lock` — flock for geo-update single-flight.
# Экосистема Oxwald — Общая архитектура и структура репозиториев

**Версия:** 1.0  
**Назначение:** мастер-документ для агентов разработки. Определяет границы трёх базовых репозиториев (`OxwaldApi`, `OxwaldDesign`, `OxwaldPass`), модель расширяемости без хардкода приложений, уровни доверия (`ECOSYSTEM` vs `EXTERNAL`) и требования к модульным `AGENTS.md`.

---

## 1. Инфраструктурные ограничения и домены

- **Сервер:** self-hosted k3s cluster (CPU-only, без GPU), PostgreSQL 17, Traefik Ingress, VictoriaMetrics, `notify-bot` (Telegram).
- **Ограничения:** никаких платных внешних API, никакого GPU-инференса на сервере (допустимы лёгкие CPU-алгоритмы на сервере и on-device ML на клиентах). Уведомления — полностью self-hosted (`ntfy` / UnifiedPush + fallback в `notify-bot`).
- **URL-префиксы на `oxwald.ru`:**
  - `https://oxwald.ru/` — витрина экосистемы и публичные сервисы
  - `https://oxwald.ru/pass` — OIDC Issuer, веб-вход, согласие OAuth, gRPC endpoint (`h2c`), личный кабинет
  - `https://oxwald.ru/pulse` — веб-вход в статистику OxwaldPulse и gRPC Ingest/Query endpoint
  - `https://oxwald.ru/ntfy` — self-hosted сервер UnifiedPush (`ntfy`)

---

## 2. Три базовых репозитория

| Репозиторий | Назначение | Потребители | Языки / стек |
|---|---|---|---|
| **`OxwaldApi`** | Единые Protobuf-контракты (`buf`), сгенерированные клиенты и готовые SDK-обёртки (SSO, JWT/JWKS, offline-паспорт, Pulse-клиент, Vault-криптография, Event/Action-шина) | `OxwaldPass` + все Go-бэкенды и Flutter-клиенты экосистемы | Protobuf v3 (`buf`), Go, Dart/Flutter |
| **`OxwaldDesign`** | Кроссплатформенная дизайн-система: общий тёмный фон экосистемы + индивидуальный акцент переднего плана, адаптивные макеты (Android + Desktop), экосистемные виджеты | `OxwaldPass` + все Flutter-приложения экосистемы | Flutter / Dart |
| **`OxwaldPass`** | Сервер и клиент хаба: единый аккаунт, OIDC/OAuth 2.1, Семья/Команды, реестр устройств и P2P-координация, `OxwaldPulse`, E2E Sync Vault, уведомления, каталог обновлений, лаунчер установленных приложений | Пользователи (Android, Linux, Windows, macOS, Web) | Go (1 бинарник: HTTP + gRPC `h2c`) + PG17; Flutter (Android + Desktop) |

```mermaid
flowchart TB
  API["OxwaldApi\n(proto + oxwald-go + oxwald_api Dart)"]
  DES["OxwaldDesign\n(Flutter UI kit + темы + акценты)"]
  ID["OxwaldPass\n(Go сервер + Flutter хаб Android/Desktop)"]
  APPS["Приложения экосистемы\n(Food, Player, Audio, Buffer, Torrent, ABook, IBook, Chat, OxL)"]
  EXT["Сторонние OAuth-приложения\n(tier = EXTERNAL)"]

  ID --> API
  ID --> DES
  APPS --> API
  APPS --> DES
  APPS -- "gRPC + OIDC (ECOSYSTEM)" --> ID
  EXT -- "только OAuth 2.1 / OIDC" --> ID
```

---

## 3. Принцип слабой связанности: добавление приложений без правки `OxwaldPass`

**Ключевое правило:** в коде сервера и клиента `OxwaldPass` **запрещено** хардкодить бизнес-логику конкретных приложений (например, «если это OxwaldFood — нарисуй холодильник» или «если это ABook — перешли в Torrent»).

Вся интеграция строится на **декларативном манифесте приложения (`AppManifest`)**, который регистрируется через админку `OxwaldPass` (или обновляется CI при релизе):

1. **Идентификация и лаунчер (как в Yandex Go):**
   - `app_id` (например, `oxwald.player`), `display_name`, `description`, `icon_svg_url`, `accent_hex`, `tier` (`ECOSYSTEM` | `EXTERNAL`).
   - `platforms`: поддерживаемые ОС (`android`, `linux`, `windows`, `macos`, `web`) и способы запуска/проверки установки на устройстве:
     - Android: `package_name` (проверка через `PackageManager` + `<queries>` в манифесте или intent-резолвер) и `uri_scheme` (`oxwald-player://`).
     - Desktop: `uri_scheme` + список стандартных путей/desktop-id (`oxwald-abook.desktop`, Windows AppUserModelID/реестр URI, macOS Bundle ID).
   - Клиент `OxwaldPass` на главном экране сам проверяет, какие приложения из каталога установлены **на этом устройстве**, и даёт запустить их в 1 клик (а неустановленные — скачать/установить или увидеть статус с другого устройства).

2. **Контент-обработчики и Dropzone (`file_handlers` / `uri_handlers`):**
   - В манифесте приложение объявляет расширения и MIME-типы, которые умеет открывать:
     - `oxwald.ibook`: `[".oxibook", ".epub", ".fb2"]`
     - `oxwald.player`: `[".mp3", ".flac", ".m4b", ".opus"]`
     - `oxwald.torrent`: `["magnet:", ".torrent"]`
     - `oxwald.buffer`: `["text/*", "image/*", "*/*"]` (универсальный приёмник)
   - При получении файла в **Share Sheet / Dropzone** или при нажатии «Открыть» на файле в **OxwaldBuffer** роутер сопоставляет расширение/MIME с манифестами установленных приложений и передаёт файл по deep link / content URI напрямую — без правки кода `OxwaldPass`.

3. **Карточки «Продолжить» (`ActivityCard`):**
   - Приложение публикует в `OxwaldPass` универсальную структуру: `{app_id, device_id, title, subtitle, progress_0_1, deep_link, expires_at}`.
   - Хаб просто рендерит активные карточки в горизонтальной ленте «Продолжить» на всех устройствах пользователя.

4. **События и действия (`Event → Action` шина):**
   - Приложение объявляет исходящие `emitted_events` (например, `abook.book_ready`, `food.item_expiring`) и входящие `supported_actions` (например, `torrent.add_task`, `player.import_path`, `food.shopping.add`).
   - Пользователь (или шаблон из манифеста) связывает `event_type → action_id` в правилах автоматизации. Хаб лишь доставляет типизированный JSON-пейлоад целевому приложению (или в кнопку уведомления), не зная внутренней логики.

5. **Статистика (`OxwaldPulse`):**
   - Приложение отправляет стандартизированные события (`metric_key`, `kind`: `duration_sec | count | bytes | ratio | label`, `value`, `tags`, `group_id`) и опционально отдаёт декларативный `PulseViewSpec` (какие 1–3 главные метрики показывать в сводной карточке приложения). Хаб рендерит графики и карточки универсально.

---

## 4. Тиры доступа: `ECOSYSTEM` vs `EXTERNAL`

Чтобы сторонние разработчики могли подключать «Войти через OxwaldPass», но не имели доступа к внутренним механизмам экосистемы:

| Возможность | `ECOSYSTEM` (свои приложения) | `EXTERNAL` (сторонние приложения) |
|---|---|---|
| OAuth 2.1 + OIDC (`openid`, `profile`, `email`) | Да | Да (с обязательным экраном согласия) |
| 1-клик SSO на устройстве (без пароля и браузера) | Да (проверка подписи APK / локального IPC) | Нет (только браузерный OAuth + экран согласия) |
| Группы Семья / Команды (`groups:read`, `groups:members`) | Да | Нет (кроме явно одобренных админом) |
| Реестр устройств, P2P discovery, X25519 key directory | Да | **Запрещено** |
| Отправка/чтение `OxwaldPulse` (`pulse:write`, `pulse:read`) | Да | **Запрещено** |
| E2E Sync Vault (`vault:rw`) | Да (изолировано по `app_id`) | **Запрещено** |
| Единая лента уведомлений и `Event → Action` | Да | **Запрещено** |
| Публикация и скачивание релизов (центр обновлений) | Да | **Запрещено** |
| Офлайн-паспорт (device-bound long-lived session) | Да | Стандартный refresh token (TTL до 30 дней) |

Проверка `tier` выполняется на сервере при выдаче токена (запрещённые скоупы отбрасываются с ошибкой `invalid_scope`) и в каждом gRPC-интерсепторе по claim `app_tier` в JWT.

---

## 5. Требования к модульным `AGENTS.md`

Во всех трёх репозиториях (`OxwaldApi`, `OxwaldDesign`, `OxwaldPass`) **обязательно** поддерживается иерархия файлов `AGENTS.md` — один корневой и по одному в каждом публичном модуле/пакете.

**Зачем:** агент, работающий над `OxwaldFood`, `OxwaldAudio` или новым приложением, должен прочитать только нужные `AGENTS.md` (50–150 строк каждый) и сразу корректно подключить библиотеку, не сканируя весь исходный код.

### Обязательная структура каждого модульного `AGENTS.md`:
1. **Назначение модуля** (2–3 предложения: что делает и когда подключать).
2. **Публичный API** (точные имена пакетов, классов, функций, RPC-методов, сигнатуры, перечисления).
3. **Готовый минимальный пример интеграции** (copy-paste код на Go или Dart).
4. **Инварианты и ограничения** (что нельзя нарушать: потокобезопасность, оффлайн-поведение, таймауты, запрещённые зависимости).
5. **Точки расширения / конфигурации** (как передать свой `OxwaldAccentTheme`, `AppManifest`, обработчики deep links).
6. **Проверка и тесты** (одна команда для запуска юнит-тестов и моков, например `FakeOxwaldAuth`).

### Карта `AGENTS.md` по репозиториям:
- **`OxwaldApi`**:
  - `AGENTS.md` (корень: выбор пакета Go vs Dart, генерация `buf`)
  - `proto/AGENTS.md` (правила эволюции контрактов, версионирование)
  - `go/auth/AGENTS.md` (gRPC/HTTP middleware проверки JWT + JWKS + revoke stream)
  - `go/pulse/AGENTS.md` (батч-отправка метрик с бэкенда)
  - `go/notify/AGENTS.md` (отправка уведомлений и событий `Event → Action`)
  - `go/p2p/AGENTS.md` (реестр устройств, discovery, каталог X25519 ключей)
  - `dart/oxwald_auth/AGENTS.md` (1-клик SSO Android/Desktop, QR, офлайн-паспорт)
  - `dart/oxwald_pulse/AGENTS.md` (клиентская очередь событий Pulse + офлайн-буфер)
  - `dart/oxwald_vault/AGENTS.md` (E2E шифрование и синк настроек/баз)
  - `dart/oxwald_intents/AGENTS.md` (регистрация форматов файлов, deep links, Dropzone)
- **`OxwaldDesign`**:
  - `AGENTS.md` (корень: подключение темы, правила отступов и типографики)
  - `lib/theme/AGENTS.md` (`OxwaldTheme`, `OxwaldAccentTheme`, палитра акцентов приложений)
  - `lib/layout/AGENTS.md` (`OxwaldScaffold`, брейкпоинты Mobile/Desktop, `OxwaldDensity`)
  - `lib/widgets/AGENTS.md` (карточки, списки, кнопки, шторки/диалоги, статусы)
  - `lib/ecosystem/AGENTS.md` (`OxwaldSsoButton`, `OxwaldContextSwitcher`, `OxwaldUpdateBanner`, `OxwaldQrScanner`)

---

## 6. Навигация по пакету ТЗ

- [TZ-OXWALD-API.md](TZ-OXWALD-API.md) — контракты Protobuf, Go SDK, Dart SDK, 1-клик SSO, офлайн-паспорт.
- [TZ-OXWALD-DESIGN.md](TZ-OXWALD-DESIGN.md) — дизайн-система `OxwaldDesign` для Android и Desktop.
- [TZ-OXWALD-ID.md](TZ-OXWALD-ID.md) — сервер `OxwaldPass` + `OxwaldPulse` и клиент хаба (Android + Desktop).
- [TZ-INTEGRATIONS.md](TZ-INTEGRATIONS.md) — отдельные ТЗ интеграции для всех приложений экосистемы и сайта `oxwald.ru`.

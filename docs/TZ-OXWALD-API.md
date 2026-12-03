# ТЗ: Репозиторий `OxwaldApi` (Контракты и SDK экосистемы)

**Репозиторий:** `github.com/DesCaldnd/OxwaldApi`  
**Назначение:** единый источник истины для gRPC/Protobuf-контрактов экосистемы и готовых библиотек интеграции для Go-бэкендов и Flutter-клиентов. Избавляет приложения от дублирования логики авторизации, проверки токенов, офлайн-сессий, телеметрии, P2P-реестра и маршрутизации файлов.

---

## 1. Структура репозитория

```
OxwaldApi/
├── AGENTS.md                         # Корневая карта модулей для агентов
├── buf.yaml
├── buf.gen.yaml                      # Генерация Go + Dart
├── proto/
│   ├── AGENTS.md
│   └── oxwald/
│       ├── id/v1/
│       │   ├── auth.proto            # Device Flow, QR-auth, SSO, Revocation stream
│       │   ├── user.proto            # Профиль, email, настройки темы/акцента
│       │   ├── groups.proto          # Семья (max 1) и Команды (N), роли, инвайты
│       │   ├── devices.proto         # Реестр устройств, Ed25519, P2P endpoints, X25519 keys
│       │   ├── apps.proto            # AppManifest, каталог релизов/обновлений
│       │   └── vault.proto           # E2E Sync Vault (непрозрачные зашифрованные blobs)
│       ├── pulse/v1/
│       │   ├── ingest.proto          # Отправка событий/агрегатов (client stream / batch)
│       │   └── query.proto           # Чтение статистики, Wrapped, лимиты хранилища
│       └── ecosystem/v1/
│           ├── notify.proto          # Уведомления, подписка, интерактивные кнопки
│           ├── activity.proto        # Карточки «Продолжить» (Handoff)
│           └── actions.proto         # Шина Event -> Action и роутинг форматов/URI
├── go/                               # Go-модуль github.com/DesCaldnd/OxwaldApi/go
│   ├── gen/                          # Сгенерированный protobuf/gRPC код
│   ├── auth/                         # JWT/JWKS interceptor, tier check, revoke cache + AGENTS.md
│   ├── groups/                       # Кэш членства в Семье/Командах + AGENTS.md
│   ├── p2p/                          # Регистрация воркера/устройства, discovery, ключи + AGENTS.md
│   ├── pulse/                        # Асинхронный батч-отправитель метрик + AGENTS.md
│   ├── notify/                       # Отправка пушей и событий Event->Action + AGENTS.md
│   └── testing/                      # FakeJWKS, FakeAuthContext для юнит-тестов приложений
└── dart/                             # Dart/Flutter pub workspace
    ├── oxwald_proto/                 # Сгенерированный Dart protobuf/gRPC
    ├── oxwald_auth/                  # 1-клик SSO, Passkey/WebAuthn, QR, офлайн-паспорт + AGENTS.md
    ├── oxwald_pulse/                 # Офлайн-очередь событий Pulse (SQLite/файл) + AGENTS.md
    ├── oxwald_vault/                 # E2E шифрование AES-256-GCM + синк с Vault + AGENTS.md
    ├── oxwald_intents/               # Открытие форматов (.oxibook и др.), Share/Dropzone + AGENTS.md
    └── oxwald_p2p/                   # Регистрация устройства, X25519 key directory, discovery + AGENTS.md
```

---

## 2. Ключевые Protobuf-контракты

### 2.1 `oxwald/id/v1/auth.proto`
- `StartQrLogin(StartQrLoginRequest) → (StartQrLoginResponse)` — выдаёт `challenge_id`, `qr_payload`, 3 варианта чисел (`number_matching_choices`) и правильное число для отображения на входящем экране.
- `PollQrLogin(PollQrLoginRequest) → (stream QrLoginStatus)` — стрим статусов (`PENDING`, `SCANNED`, `APPROVED` + authorization code, `DENIED`, `EXPIRED`).
- `ApproveQrLogin(ApproveQrLoginRequest) → (Empty)` — вызывается с уже залогиненного устройства (требует выбранное число и подпись Ed25519 устройства).
- `IssueOfflinePassport(IssueOfflinePassportRequest) → (OfflinePassport)` — выдаёт подписанный сервером Ed25519-сертификат устройства (`user_id`, `device_id`, `family_id`, `team_ids`, `issued_at`, `expires_at` +30 дней).
- `SubscribeRevocations(SubscribeRevocationsRequest) → (stream RevocationEvent)` — стрим отзывов устройств, сессий и исключений из Семьи/Команд (для бэкендов приложений и активных клиентов).

### 2.2 `oxwald/id/v1/groups.proto`
- Модели:
  - `Family { id, name, owner_id, members[] }` — у пользователя не более 1 семьи.
  - `Team { id, name, owner_id, members[], app_permissions[] }` — у пользователя 0..N команд.
  - `GroupMember { user_id, display_name, avatar_url, role, joined_at, expires_at (optional, на будущее для гостевого доступа) }`.
- RPC: `GetMyGroups`, `CreateFamily`, `CreateTeam`, `CreateInvite` (возвращает ссылку, QR и короткий код), `AcceptInvite`, `UpdateMemberRole`, `RemoveMember`, `LeaveGroup`.

### 2.3 `oxwald/id/v1/devices.proto`
- Модель `Device`: `device_id`, `user_id`, `name`, `platform` (`ANDROID|LINUX|WINDOWS|MACOS|SERVER_WORKER`), `ed25519_pub`, `x25519_pub`, `capabilities[]` (например `gpu:cuda`, `storage:raid`, `audio:sink`), `lan_endpoints[]`, `last_seen_at`, `revoked_at`.
- RPC:
  - `RegisterDevice`, `UpdateDeviceHeartbeat`, `ListMyDevices`, `RevokeDevice`.
  - `ListGroupDeviceKeys(group_type, group_id)` — возвращает подписанный сервером бандл публичных ключей Ed25519/X25519 всех активных устройств пользователя/Семьи/Команды (для E2E Buffer, Torrent-кластера и P2P OxwaldAudio).
  - `PublishP2PEndpoint` / `WatchGroupPeers` — легковесный discovery/rendezvous для P2P-приложений (Torrent, Audio, Buffer LAN).

### 2.4 `oxwald/id/v1/apps.proto`
- Модель `AppManifest`: `app_id`, `tier` (`ECOSYSTEM|EXTERNAL`), `name`, `accent_hex`, `icon_url`, `platforms[]`, `android_package`, `uri_scheme`, `file_handlers[]` (расширения и MIME), `emitted_events[]`, `supported_actions[]`, `pulse_view_spec`.
- Модель `AppRelease`: `app_id`, `platform`, `version`, `build_number`, `download_url`, `sha256`, `signature_ed25519`, `changelog`, `published_at`.
- RPC: `ListApps`, `GetAppManifest`, `CheckUpdates`, `PublishRelease` (для CI-токена).

### 2.5 `oxwald/id/v1/vault.proto`
- E2E Sync Vault: сервер хранит только шифротекст, не зная ключа.
- Модель `VaultBlob`: `app_id`, `slot_key` (например `settings`, `player_db_backup`), `version`, `ciphertext` (AES-256-GCM), `nonce`, `kdf_salt`, `updated_at`, `size_bytes`.
- RPC: `GetVaultMeta`, `UploadBlob(stream)`, `DownloadBlob(stream)`, `DeleteBlob`.
- Защита от конфликтов: оптимистичная блокировка по `expected_version`.

### 2.6 `oxwald/pulse/v1/ingest.proto` & `query.proto`
- `PulseEvent`: `event_id` (UUIDv7, идемпотентность), `app_id`, `device_id`, `group_id` (optional), `metric_key`, `kind` (`DURATION_SEC|COUNT|BYTES|RATIO|LABEL`), `num_value`, `str_value`, `tags` (map<string,string>, макс 8 ключей), `occurred_at`.
- `IngestBatch(IngestBatchRequest) → (IngestBatchResponse)` — принимает до 500 событий за вызов, возвращает `accepted`, `deduplicated`, `retry_after_sec`.
- `QuerySummary`, `QueryTimeSeries`, `QueryAppBreakdown`, `QueryWrapped`, `GetStorageUsage` (возвращает заполненность по 3 лимитам: глобальный, по приложению, по пользователю).

### 2.7 `oxwald/ecosystem/v1/notify.proto`, `activity.proto`, `actions.proto`
- `NotifyService`: `PushNotification` (title, body, app_id, priority, `action_buttons[]`, `collapse_key`), `SubscribeNotifications(stream)`, `MarkRead`, `ExecuteNotificationAction`.
- `ActivityService`: `UpsertActivityCard`, `ClearActivityCard`, `ListActiveCards` (карточки «Продолжить»).
- `ActionService`: `EmitEvent(app_id, event_type, payload_json)`, `ListMyRules`, `UpsertRule`, `ResolveFileHandler(filename, mime_type)` (какие приложения экосистемы умеют открыть этот файл).

---

## 3. Требования к Go SDK (`go/`)

1. **`go/auth`:**
   - Автоматическая загрузка и фоновое обновление JWKS с `https://oxwald.ru/pass/.well-known/jwks.json` (с кэшем на случай временной недоступности `OxwaldPass`).
   - Готовые `UnaryServerInterceptor` и `StreamServerInterceptor` для gRPC + `net/http` middleware.
   - Извлекает из JWT структуру `AuthPrincipal { UserID, DeviceID, AppID, AppTier, Email, FamilyID, Teams map[string]Role, Scopes }`.
   - Опция `RequireTier(TierEcosystem)` и `RequireScope("food:write")`.
   - Подписка на `SubscribeRevocations`: локальный in-memory blacklist отозванных `device_id` / `session_id` (чтобы отзыв срабатывал за < 2 сек, не дожидаясь истечения 15-минутного JWT).
2. **`go/pulse`:**
   - Неблокирующий ring-buffer в памяти (до 2000 событий), фоновая отправка батчами раз в 30 сек или по заполнению 100 событий; при недоступности сервера — exponential backoff без падения основного сервиса.
3. **`go/p2p` и `go/notify`:**
   - Тонкие обёртки с автоматическим переподключением gRPC и пробросом сервисного/пользовательского токена.

---

## 4. Требования к Dart/Flutter SDK (`dart/`)

### 4.1 `oxwald_auth` — 1-клик SSO и Офлайн-паспорт
Это критический модуль, обеспечивающий «вход 1 раз на устройстве → 1 клик в любом другом приложении»:

1. **Поток 1-клик SSO на Android:**
   - SDK проверяет, установлено ли приложение `OxwaldPass` (`ru.oxwald.pass`) и совпадает ли SHA-256 сертификат подписи APK с доверенным.
   - Если установлено: запускает Intent `ru.oxwald.pass.ACTION_SSO_AUTH` с параметрами PKCE (`code_challenge`, `client_id`, `scopes`).
   - `OxwaldPass` показывает компактный BottomSheet «Войти в <App> как <Имя>?» с одной кнопкой «Продолжить» → возвращает `authorization_code` → SDK обменивает его на пару `access_token` + `refresh_token` + `OfflinePassport`.
   - Если `OxwaldPass` не установлен: fallback через Chrome Custom Tabs на `https://oxwald.ru/pass/authorize` (где может быть активная веб-сессия).
2. **Поток 1-клик SSO на Desktop (Linux, Windows, macOS):**
   - `OxwaldPass` при работе держит локальный защищённый IPC-брокер:
     - Linux/macOS: Unix Domain Socket `$XDG_RUNTIME_DIR/oxwald-pass/sso.sock` (права `0600`, проверка `SO_PEERCRED` UID).
     - Windows: Named Pipe `\\.\pipe\oxwald-pass-sso` с DACL только для текущего SID пользователя.
   - SDK отправляет PKCE-запрос в сокет → `OxwaldPass` выводит окно/уведомление «Войти в <App> в 1 клик» → отдаёт `authorization_code`.
   - Fallback: loopback HTTP-сервер на `127.0.0.1:<ephemeral_port>` + системный браузер (RFC 8252).
3. **Долгоживущая сессия (без ежемесячного ручного перелогина):**
   - Refresh token привязан к аппаратному ключу Ed25519 устройства и имеет скользящее окно жизни **180 дней** (при каждом обновлении access token выдаётся новый refresh token ещё на 180 дней).
   - Хранение токенов и ключей: `flutter_secure_storage` (Android Keystore / Linux libsecret / Windows DPAPI / macOS Keychain).
4. **Офлайн-паспорт (`OfflinePassport`):**
   - При каждом успешном обновлении токена SDK обновляет локальный подписанный сервером `OfflinePassport` (TTL 30 дней).
   - Если self-hosted сервер недоступен или нет интернета: `OxwaldAuth.currentState` возвращает `AuthState.offlineAuthenticated(principal)` (при условии валидной подписи и `now < expires_at`). Приложение **не разлогинивает** пользователя и продолжает локальную работу.

### 4.2 `oxwald_pulse`
- Локальная очередь в SQLite/файле (до 10 МБ на клиенте, FIFO при переполнении), батч-отправка при наличии сети и зарядки/Wi-Fi (настраивается).
- Автоматическая генерация `event_id` (UUIDv7) для идемпотентности при ретраях.

### 4.3 `oxwald_vault`
- Выводит мастер-ключ шифрования Vault локально (или получает обёрнутый ключ через E2E-протокол устройств — сервер никогда не видит открытый ключ).
- Шифрует/дешифрует JSON-настройки и бинарные бэкапы (SQLite-дампы) через AES-256-GCM, поддерживает чанковую загрузку и разрешение конфликтов по версии.

### 4.4 `oxwald_intents`
- Унифицированный API для регистрации и вызова обработчиков файлов/URI:
  - `OxwaldIntents.openFile(path, mimeType)` — запрашивает локальный кэш `AppManifest`, находит установленное приложение экосистемы (например, `.oxibook` → `OxwaldIBook`), открывает файл напрямую через `FileProvider` (Android) / URI+path (Desktop).
  - `OxwaldIntents.sendAction(targetAppId, actionId, payload)` — вызов именованного действия (например, передача файла/magnet из `OxwaldBuffer` в `OxwaldTorrent`).

---

## 5. Критерии приёмки `OxwaldApi`

1. `buf lint` и `buf breaking` проходят без ошибок; генерация Go и Dart воспроизводима одной командой `make gen`.
2. Все модули в `go/` и `dart/` имеют актуальные `AGENTS.md` по стандарту из `TZ-ARCHITECTURE.md` §5.
3. Покрытие юнит-тестами >= 80% для `go/auth` (включая отзыв и кэш JWKS), `dart/oxwald_auth` (включая офлайн-паспорт и рефреш), `dart/oxwald_vault` (шифрование/конфликты) и `dart/oxwald_pulse` (офлайн-очередь).
4. Предоставлены готовые моки (`go/testing`, `dart/oxwald_auth/testing.dart`) для тестирования приложений без запущенного сервера `OxwaldPass`.

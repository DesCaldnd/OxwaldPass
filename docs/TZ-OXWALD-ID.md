# ТЗ: Репозиторий `OxwaldPass` (Сервер и Хаб экосистемы + OxwaldPulse)

**Репозиторий:** `github.com/DesCaldnd/OxwaldPass`  
**URL:** `https://oxwald.ru/pass`, `https://oxwald.ru/pulse`  
**Стек:**
- **Сервер:** Go 1.24+, один бинарник (HTTP + gRPC `h2c` на одном порту `:8080`), PostgreSQL 17, встроенные веб-шаблоны (`embed` + `html/template`), деплой в self-hosted k3s cluster (CPU-only, без GPU).
- **Уведомления:** self-hosted `ntfy` (UnifiedPush) + fallback в существующий `notify-bot` (Telegram).
- **Клиент:** Flutter (Android, Linux, Windows, macOS) на базе `OxwaldApi` и `OxwaldDesign`.
- **Дизайн-эталон:** `design/mockups.html` и `design/logo.svg`.

---

## 1. Структура репозитория

```
OxwaldPass/
├── AGENTS.md                   # Карта модулей сервера и клиента
├── design/                     # logo.svg, mockups.html, desktop_mockups.html
├── docs/                       # Пакет ТЗ (TZ-*.md)
├── server/
│   ├── cmd/oxwaldpass/         # serve, migrate, bootstrap-owner, healthcheck
│   ├── internal/
│   │   ├── config/
│   │   ├── db/                 # Миграции SQL (goose/golang-migrate), sqlc/pgxpool
│   │   ├── oidc/               # OAuth 2.1 / OIDC (zitadel/oidc или fosite), JWKS, PKCE, Device Flow
│   │   ├── auth/               # Passkeys (go-webauthn), QR+number matching, TOTP 2FA, argon2id, OfflinePassport
│   │   ├── registration/       # Режимы регистрации (invite-only / approval queue / closed)
│   │   ├── groups/             # Семья (max 1) и Команды (N), роли, инвайты
│   │   ├── devices/            # Реестр устройств, Ed25519/X25519 key directory, P2P discovery, revocations
│   │   ├── apps/               # Реестр AppManifest, тиры ECOSYSTEM/EXTERNAL, каталог релизов
│   │   ├── pulse/              # Ingest, агрегаты, Query, Wrapped, 3-уровневый квотер/pruner
│   │   ├── vault/              # E2E Sync Vault (streaming blobs, optimistic locking)
│   │   ├── ecosystem/          # Уведомления (ntfy + notify-bot), ActivityCard, шина Event->Action
│   │   └── web/                # Веб-UI: вход, согласие OAuth, device-код, регистрация по инвайту, админка
│   └── Dockerfile
├── client/                     # Flutter-приложение OxwaldPass (Android + Linux + Windows + macOS)
│   ├── lib/
│   │   ├── core/               # Конфиг, DI, локальный SSO-брокер (Android Intent / Desktop IPC)
│   │   ├── features/
│   │   │   ├── auth/           # Вход, Passkey, QR-сканер, Number Matching sheet, 2FA TOTP
│   │   │   ├── hub/            # Главная: «Продолжить», установленные приложения (1 клик), обновления
│   │   │   ├── pulse/          # OxwaldPulse: графики, карточки приложений, Wrapped, квоты
│   │   │   ├── feed/           # Единая лента уведомлений с интерактивными действиями + правила Event->Action
│   │   │   ├── devices/        # Реестр устройств, активные сессии, отзыв
│   │   │   ├── account/        # Личный кабинет: профиль, email, Семья/Команды, безопасность, тема, Vault
│   │   │   ├── dropzone/       # Share Sheet (Android) + Dropzone (Desktop) + роутинг по манифестам
│   │   │   └── admin/          # Управление регистрацией, инвайтами, заявками, AppManifest, лимитами Pulse
│   └── android/ linux/ windows/ macos/
└── deploy/
    └── k3s/                    # Манифесты: PostgreSQL 17, oxwaldpass, ntfy, Traefik IngressRoute
```

---

## 2. Схема данных PostgreSQL 17 (ядро)

Основные таблицы (все UUIDv7, `timestamptz`):

1. **`users`**: `id`, `username` (unique, citext), `display_name`, `email` (**NOT NULL**, unique, citext), `email_verified_at` (под будущий почтовый сервис), `avatar_url`, `password_hash` (argon2id), `is_owner` (bool), `theme_mode`, `accent_override_hex`, `disabled_at`, `created_at`.
2. **`user_totp`**: `user_id`, `secret_enc`, `enabled_at`, `backup_codes_hashes[]` (опциональный 2FA через приложения-аутентификаторы).
3. **`webauthn_credentials`**: `id`, `user_id`, `credential_id`, `public_key`, `sign_count`, `name`, `created_at`, `last_used_at`.
4. **`registration_settings`**: singleton-таблица: `mode` (`INVITE_ONLY | APPROVAL_QUEUE | CLOSED`), `updated_at`.
5. **`invites`**: `id`, `code` (короткий код `OXW-XXXX` + длинный токен ссылки), `created_by`, `target_group_type` (`NONE | FAMILY | TEAM`), `target_group_id`, `target_role`, `max_uses`, `used_count`, `expires_at`, `revoked_at`.
6. **`access_requests`**: `id`, `username`, `email`, `display_name`, `note`, `status` (`PENDING | APPROVED | REJECTED`), `reviewed_by`, `created_at`.
7. **`families`**: `id`, `name`, `owner_id`, `created_at`.
8. **`family_members`**: `user_id` (**PRIMARY KEY** — жёсткий инвариант БД: пользователь состоит максимум в 1 семье!), `family_id`, `role` (`OWNER | ADULT | MEMBER`), `joined_at`.
9. **`teams`**: `id`, `name`, `owner_id`, `created_at`.
10. **`team_members`**: `(team_id, user_id)` PK, `role` (`OWNER | ADMIN | MEMBER | GUEST`), `joined_at`, `expires_at` *(nullable, задел под будущий временный гостевой доступ)*.
11. **`team_app_permissions`**: `(team_id, app_id)` PK, `permissions_json` (гранулярные права команды в конкретном приложении).
12. **`devices`**: `id`, `user_id`, `name`, `platform`, `ed25519_pub`, `x25519_pub`, `capabilities[]`, `lan_endpoints_json`, `last_seen_at`, `revoked_at`.
13. **`sessions`**: `id`, `user_id`, `device_id`, `app_id`, `refresh_token_hash`, `ip`, `geo_city` (локальный DB-IP Lite), `user_agent`, `sliding_expires_at` (+180 дней при каждом обновлении), `revoked_at`.
14. **`apps`**: `app_id` PK, `tier` (`ECOSYSTEM | EXTERNAL`), `client_secret_hash`, `redirect_uris[]`, `allowed_scopes[]`, `manifest_json` (иконка, цвет, `android_package`, `uri_scheme`, `file_handlers`, `emitted_events`, `supported_actions`, `pulse_view_spec`), `created_at`.
15. **`app_releases`**: `id`, `app_id`, `platform`, `version`, `build_number`, `file_path`, `sha256`, `signature_ed25519`, `changelog`, `published_at`.
16. **`pulse_events`**: `event_id` PK, `user_id`, `app_id`, `device_id`, `group_id`, `metric_key`, `kind`, `num_value`, `str_value`, `tags_json`, `payload_bytes`, `occurred_at`, `ingested_at`. Партиционирование по месяцам/дням + индексы по `(user_id, occurred_at)`, `(app_id, occurred_at)`.
17. **`pulse_daily_agg`**: `(day, user_id, app_id, metric_key, group_id)` PK, `sum_val`, `count_val`, `min_val`, `max_val`, `top_labels_json`.
18. **`pulse_quotas`**: `scope_type` (`GLOBAL | APP | USER`), `scope_id` (`*` | `app_id` | `user_id`), `max_bytes` (bigint), `updated_at`.
19. **`vault_blobs`**: `(user_id, app_id, slot_key)` PK, `version`, `size_bytes`, `storage_path`, `nonce`, `kdf_salt`, `updated_at`.
20. **`notifications`**: `id`, `user_id`, `app_id`, `title`, `body`, `priority`, `actions_json`, `collapse_key`, `read_at`, `created_at`.
21. **`activity_cards`**: `(user_id, app_id, device_id)` PK, `title`, `subtitle`, `progress`, `deep_link`, `expires_at`, `updated_at`.
22. **`automation_rules`**: `id`, `user_id`, `source_app_id`, `event_type`, `target_app_id`, `action_id`, `mapping_json`, `enabled`.

---

## 3. Требования к серверу (`server/`)

### 3.1 Аутентификация, OIDC и сессии
- **OIDC / OAuth 2.1:** Discovery (`https://oxwald.ru/pass/.well-known/openid-configuration`), JWKS (`Ed25519` с ротацией ключей и `kid`), Authorization Code + PKCE (`S256` обязателен), Refresh Token Rotation, Device Authorization Grant (RFC 8628).
- **JWT Claims:** `sub` (`user_id`), `email`, `name`, `did` (`device_id`), `sid` (`session_id`), `aud` (`app_id`), `app_tier` (`ECOSYSTEM|EXTERNAL`), `fam` (`family_id`), `teams` (компактная карта `team_id:role`), `scope`. TTL access token = 15 мин.
- **Тиры доступа (`ECOSYSTEM` vs `EXTERNAL`):** при выдаче токена для `EXTERNAL` разрешены только `openid`, `profile`, `email`. Попытка запросить `pulse:*`, `devices:*`, `vault:*`, `groups:*`, `notify:*`, `actions:*` отклоняется с `invalid_scope`.
- **Способы входа:**
  1. **Passkeys (WebAuthn)** — основной.
  2. **QR + Number Matching:** входящее устройство вызывает `StartQrLogin`, показывает QR + случайное 2-значное число; залогиненное устройство сканирует QR, видит 3 числа на выбор, выбирает совпавшее и подписывает подтверждение ключом устройства.
  3. **Пароль (argon2id) + опциональный 2FA TOTP** (RFC 6238, совместим с Aegis / Google Authenticator / Bitwarden) + 10 одноразовых кодов восстановления.
  4. **1-клик SSO на устройстве:** `OxwaldPass` на том же устройстве выдаёт одноразовый authorization code (PKCE) доверенному `ECOSYSTEM`-приложению через локальный канал без повторного ввода пароля.
- **Долгоживущие сессии и Офлайн-паспорт:**
  - Refresh token живёт **180 дней** (sliding window — продлевается при каждом рефреше) и привязан к `device_id`. При активном пользовании логиниться руками снова не требуется.
  - `IssueOfflinePassport` выдаёт подписанный Ed25519-сертификат на **30 дней**, позволяющий приложениям работать локально даже при недоступности сервера.
- **Ограничение регистрации (без лазания в логи сервера):**
  - Первичная инициализация владельца: одна CLI-команда `oxwaldpass bootstrap-owner` при деплое.
  - Далее всё управляется из UI приложения `OxwaldPass` (раздел «Админка / Приглашения»):
    - В режиме **`INVITE_ONLY`** (по умолчанию): владелец в 1 клик создаёт инвайт-ссылку / QR / короткий код (`OXW-74K9`) прямо в приложении (с выбором: просто аккаунт, сразу в Семью или сразу в Команду) и отправляет человеку в мессенджер.
    - В режиме **`APPROVAL_QUEUE`**: человек заполняет форму (логин, email, пароль, имя) на `oxwald.ru/pass/register` → владельцу прилетает пуш в Ленту `OxwaldPass` с кнопками «Одобрить» / «Отклонить».
    - В режиме **`CLOSED`**: новые регистрации не принимаются.

### 3.2 OxwaldPulse — сбор, выдача и 3-уровневый контроль объёма
- **URL:** `https://oxwald.ru/pulse` (веб-дашборд + gRPC).
- **Приём (`IngestBatch`):** доступен только `tier = ECOSYSTEM`. Валидация размера события (<= 4 КБ), дедупликация по `event_id`, запись в `pulse_events` и инкрементальное обновление `pulse_daily_agg`.
- **Три одновременных лимита объёма (`pulse_quotas`):**
  1. **Глобальный лимит** (например, 2048 МБ на весь сервер).
  2. **Лимит на приложение** (например, `oxwald.buffer` <= 256 МБ, `oxwald.player` <= 512 МБ).
  3. **Лимит на пользователя** (например, 512 МБ на аккаунт).
- **Алгоритм автоочистки (Quota Pruner):**
  - Запускается фоново каждые 15 минут (и по триггеру при вставке больших батчей).
  - Подсчитывает фактический объём (`SUM(payload_bytes)` + поправочный коэффициент индексов/таблицы `pg_total_relation_size`).
  - Проверяет **все 3 лимита одновременно** (в порядке: сначала превышения по `(user_id)`, затем по `(app_id)`, затем глобальный `GLOBAL`).
  - При превышении 90% любого из лимитов: гарантирует, что старые записи свёрнуты в `pulse_daily_agg`, и удаляет самые старые сырые события (`ORDER BY occurred_at ASC`) до снижения ниже 75% этого лимита.
  - Раз в сутки выполняется `VACUUM` / дроп пустых старых партиций, чтобы место реально возвращалось ОС.
  - В админке `OxwaldPass` все 3 типа лимитов редактируются на лету без перезапуска сервера.

### 3.3 E2E Sync Vault
- Хранит зашифрованные на клиенте слоты настроек и локальных бэкапов (например, база статистики `OxwaldPlayer`, закладки `OxwaldIBook`, профили `OxwaldAudio`).
- Квота на пользователя (по умолчанию 500 МБ, настраивается в админке).
- Оптимистичная блокировка (`expected_version`) исключает тихую перезапись при одновременном синке с двух устройств.

### 3.4 Уведомления и шина `Event → Action`
- Интеграция с self-hosted **`ntfy`** (деплоится рядом в k3s): при создании уведомления сервер публикует лёгкий wake-up/payload в топик устройства UnifiedPush + шлёт полный объект в активный gRPC-стрим `SubscribeNotifications` (для Desktop и активного Android).
- **Fallback в `notify-bot`:** критичные события безопасности (новый вход, заявка на регистрацию, отзыв устройства) дублируются в существующий Telegram `notify-bot`, если устройство не подтвердило доставку за 30 сек.
- **Шина `Event → Action`:** при получении `EmitEvent(app_id, event_type, payload)` сервер проверяет активные `automation_rules` пользователя и либо пушит команду целевому устройству/приложению, либо создаёт интерактивное уведомление с кнопкой выполнения `action_id`.

---

## 4. Требования к клиенту `OxwaldPass` (Flutter: Android + Desktop)

Использует `OxwaldDesign` (акцент `OxwaldAccents.id` — мята `#5EEAD4` на общем фоне `#0F0C1D`) и `OxwaldApi`.

### 4.1 Адаптивная навигация (`OxwaldScaffold`)
- **Android (`compact`):** 5 вкладок в нижней навигации — **Главная**, **Pulse**, **Лента**, **Устройства**, **Я**.
- **Desktop (`expanded`):** левый сайдбар 240px с теми же 5 разделами + системный трей (быстрые действия, статус синхронизации, выход) + глобальный хоткей вызова окна и Dropzone.

### 4.2 Экраны и функциональность
1. **Главная (Хаб):**
   - Верхняя панель: приветствие, кнопка быстрого QR-сканера (подтверждение входа на другом устройстве).
   - **«Продолжить»:** горизонтальная лента активных `ActivityCard` со всех устройств пользователя (клик открывает deep link или показывает статус на удалённом устройстве).
   - **«Приложения» (как в Yandex Go):**
     - Автоматически проверяет, какие `ECOSYSTEM`-приложения установлены на **этом** устройстве (Android `PackageManager` / Desktop URI & `.desktop`/реестр).
     - Установленные приложения отображаются первыми с индикатором готовности и **запускаются в 1 клик** (с пробросом контекста, если нужно).
     - Неустановленные (но доступные для этой ОС) имеют бейдж «Установить» (ведёт в центр обновлений).
     - Доступные только на другой ОС (например, `OxwaldABook` на телефоне или `OxwaldIBook` на ПК) помечаются мягкой подписью («на ПК Desktop-PC»).
   - **Центр обновлений:** плашка доступных релизов из `app_releases`, проверка SHA-256 и Ed25519-подписи, установка APK через Android `PackageInstaller` / скачивание установщика на Desktop.
2. **OxwaldPulse:**
   - Фильтры периода: *Неделя / Месяц / Год / Wrapped*.
   - Переключатель контекста (`OxwaldContextSwitcher`): *Личное / Семья / Команда*.
   - Стек-график активности по дням (цвета берутся из `accent_hex` манифестов приложений).
   - Универсальный список карточек по приложениям (рендерится по `pulse_view_spec`, без хардкода приложений).
   - Экран **Oxwald Wrapped** (итоги года).
   - Индикатор занятого места Pulse и кнопка настроек приватности/лимитов.
3. **Лента (Уведомления и Автоматизации):**
   - Хронологическая лента уведомлений с фильтрами по приложениям и кнопками действий прямо в карточке.
   - Подраздел **«Правила автоматизации»**: простой конструктор «Когда приложение A присылает событие X → выполнить действие Y в приложении B» (списки берутся из `AppManifest`).
4. **Устройства и Сессии:**
   - Карточка текущего устройства (отпечаток Ed25519, статус офлайн-паспорта).
   - Список всех устройств аккаунта и групп (онлайн-индикатор, платформа, активные приложения).
   - Активные веб-сессии (браузер, город, IP) с кнопкой «Завершить» и «Выйти везде».
5. **Я (Личный кабинет):**
   - Профиль: имя, username, аватар, **email** (редактируемый, с индикацией статуса для будущей почты).
   - **Семья** (создать / участники / пригласить по QR или коду / выйти — не более 1).
   - **Команды** (список всех команд пользователя, создание новой, роли, права по приложениям, инвайты).
   - **Безопасность:** Passkeys, пароль, **опциональный 2FA TOTP** (мастер подключения с QR + резервные коды), журнал входов.
   - **Подключённые приложения:** список `ECOSYSTEM` и `EXTERNAL` приложений с возможностью отозвать доступ.
   - **Оформление:** выбор «Цвет каждого приложения» или единый личный акцент (синхронизируется по профилю).
   - **E2E Sync Vault:** список сохранённых бэкапов по приложениям, размер, кнопка принудительной синхронизации.
   - **Админка** (видна только при `is_owner = true`): режим регистрации (`Invite-only` / `Approval queue` / `Closed`), генерация инвайтов, очередь заявок, управление `AppManifest` и тирами (`ECOSYSTEM`/`EXTERNAL`), настройка всех 3 типов лимитов `OxwaldPulse`.
6. **Share Sheet (Android) и Dropzone (Desktop):**
   - При получении файла/текста/ссылки (через Android «Поделиться → OxwaldPass» или перетаскивание в окно/трей на Desktop):
     1. Определяет тип контента (расширение, MIME, URI-схема, размер файла).
     2. Сопоставляет с `file_handlers` установленных приложений из `AppManifest`:
        - `.oxibook` / `.epub` → предлагает сразу открыть в `OxwaldIBook` (или отправить в `OxwaldBuffer`).
        - `magnet:` / `.torrent` → `OxwaldTorrent` (с выбором: Личное / Семья / Команда).
        - Большой файл (> порога, например 25 МБ) → предлагает `OxwaldTorrent` вместо `OxwaldBuffer`.
        - Текст / фото / мелкий файл → `OxwaldBuffer` (выбор группы).
     3. Если подходит ровно 1 специализированное приложение (и пользователь включил авто-роутинг) — перенаправляет сразу в 1 клик.

---

## 5. Будущее развитие (Post-MVP, учтено в архитектуре)

- **Self-hosted почтовый сервис уведомлений:** поле `email` уже обязательно и уникально в `users`; позже добавляется SMTP-отправщик для подтверждения email, дайджестов и восстановления доступа.
- **Временный гостевой доступ:** поле `expires_at` уже есть в `team_members`; позже добавляется UI создания гостевых QR на N часов с авто-ротацией ключей по истечении срока.

---

## 6. Критерии приёмки `OxwaldPass`

1. **SSO в 1 клик:** после входа в `OxwaldPass` на Android и Desktop запуск второго приложения экосистемы позволяет войти в 1 клик без пароля и браузера.
2. **QR + 2FA:** вход на ПК по QR с подтверждением числа (number matching) на телефоне занимает < 10 сек; опциональный TOTP работает со стандартными аутентификаторами.
3. **Изоляция `EXTERNAL`:** тестовое стороннее OAuth-приложение проходит OIDC-вход, но получает `PERMISSION_DENIED` / `invalid_scope` на любые вызовы Pulse, Devices, Vault и Groups.
4. **Инвариант групп:** БД и API не позволяют пользователю состоять в 2 Семьях, но позволяют состоять в 1 Семье и >= 3 Командах одновременно.
5. **Ограничение регистрации:** владелец создаёт инвайт-код из приложения (без SSH и логов сервера), новый пользователь регистрируется с обязательным email и попадает в нужную группу.
6. **Лимиты Pulse:** при одновременном задании глобального, прикладного и пользовательского лимитов Quota Pruner удерживает объём в рамках каждого из них, сохраняя суточные агрегаты.
7. **Офлайн-паспорт:** при остановке сервера `oxwaldpass` клиентские приложения продолжают работать локально (не выкидывают на логин) и синхронизируют очередь Pulse после подъёма сервера.
8. **Деплой:** сервер работает в k3s под `https://oxwald.ru/pass` и `https://oxwald.ru/pulse`, потребляет <= 150 МБ RAM в простое.

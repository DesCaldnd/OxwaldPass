# HANDOFF: Фаза 1 — `OxwaldPass` + `OxwaldPulse`

Этот документ предназначен для продолжения работы в новой сессии с полным сохранением контекста, решений и правил разработки пользователя.

---

## 1. Обязательные правила разработки (от пользователя)

1. **Режим работы — мультиагентная оркестрация:**
   - Главный агент **только оркестрирует**, делегируя реализацию независимых модулей параллельным субагентам без пересечения по файлам.
   - Обязательно **покрывать весь код тестами** (unit / widget / integration) и проверять их прохождение.
   - **Периодически писать отчёты в чат** о завершённых этапах и запущенных субагентах.
   - **В конце удалить все временные файлы** (черновики, scratch-артефакты, временные конфиги) и проверить чистоту `git status`.
   - **`HANDOFF.md` удалить перед финальным мёржем в `main`** (это временный файл передачи контекста между сессиями).
2. **Публичный репозиторий и безопасность:**
   - Репозиторий `https://github.com/DesCaldnd/OxwaldPass` уже переведён в `public`.
   - На ветке `main` включён **Branch Protection**: прямые пуши запрещены для всех (`enforce_admins: true`), изменения попадают в `main` **только через Pull Request**, мёржить PR может только владелец (`DesCaldnd`).
   - Работать в ветке `feat/phase-1` (или подветках от неё), в конце открыть PR в `main`.
   - **Никаких секретов, ключей, паролей, внутренних имён машин/железа и личных данных** в коде, конфигах и git-истории (использовать Kubernetes Secrets / GitHub Secrets).
3. **Нейминг и URL:**
   - Итоговое название приложения и репозитория: **`OxwaldPass`** (вместо `OxwaldId`, т.к. `l` и `I` визуально сливались).
   - URL-префиксы на `oxwald.ru`:
     - `https://oxwald.ru/pass` (OIDC Issuer, Web UI, REST API, gRPC `h2c`)
     - `https://oxwald.ru/pulse` (веб-дашборд и gRPC `OxwaldPulse`)
     - `https://oxwald.ru/ntfy` (self-hosted UnifiedPush `ntfy`)
   - Протобуф-пакеты в `OxwaldApi` сохраняют имена `oxwald.id.v1`, `oxwald.pulse.v1`, `oxwald.ecosystem.v1` (обратная совместимость контрактов), а дефолтные URL-префиксы уже обновлены на `/pass` и запушены в `DesCaldnd/OxwaldApi` (`dd3f003`).
4. **Дизайн и UX:**
   - Все приложения строго на дизайн-системе **`OxwaldDesign`** (`https://github.com/DesCaldnd/OxwaldDesign.git`, ветка `master`, акцент `OxwaldAccents.id` `#5EEAD4` на фоне `#0F0C1D`).
   - И мобильные (`design/mockups.html`, 17 экранов), и десктопные (`design/desktop_mockups.html`, 7 экранов) макеты **согласованы пользователем**.
   - **Обязательное условие пользователя по UX:**
     - На телефоне должен быть явный путь до страницы **«Центр обновлений»** (с баннера обновлений на Главной + из раздела «Я» / «Приложения»).
     - Логин/регистрация/OAuth/2FA должны работать **и в Web UI, и нативно внутри приложений (Android + Desktop)** с аналогичным интерфейсом.
   - **Ограничение регистрации без SSH на сервер:** разовая команда `oxwaldpass bootstrap-owner` при первом деплое, далее всё управление из UI (Админка владельца): `INVITE_ONLY` (генерация ссылки / QR / кода `OXW-XXXX` с привязкой к Семье или Команде), `APPROVAL_QUEUE` (заявки с пуш-уведомлением «Одобрить/Отклонить»), `CLOSED`.
5. **Инфраструктура, хранение и CI/CD:**
   - Сервер: `oxwald@oxwald.ru` (passwordless SSH `BatchMode=yes`, `sudo -n k3s kubectl`).
   - Хранение в k3s:
     - **NVMe SSD (`StorageClass: local-path`)** — для PostgreSQL 17, `ntfy` кэша.
     - **RAID1 HDD (`/mnt/hdd1`, `StorageClass: hdd`, ReclaimPolicy `Retain`)** — **для больших файлов** (E2E Sync Vault blobs, бинарники/артефакты релизов, бэкапы).
     - При необходимости допустимы Redis (`REDIS_URL`) и S3.
   - Telegram fallback: существующий `notify-bot` в namespace `server-services` (`http://notify-bot.server-services.svc.cluster.local:8080`).
   - Traefik Ingress паттерн на `oxwald.ru` (как в `oxwaldfood`): `networking.k8s.io/v1` `Ingress` с `ingressClassName: traefik`, `traefik.ingress.kubernetes.io/router.entrypoints: web,websecure`, `tls: [{hosts: ["oxwald.ru"]}]`, порт сервиса с именем `h2c`.
   - GitHub Actions раннеры: **self-hosted ARC-раннеры** с меткой **`runs-on: oxwald-k3s`** (как в `DesCaldnd/OxwaldDesign/.github/workflows/ci.yml`, с security gate `if: github.actor == 'DesCaldnd' && github.repository == 'DesCaldnd/OxwaldPass'`).
   - Подпись релизов:
     - **Android APK:** использовать keystore `C:\Users\ivanl\.android\keystores\oxwald` (загрузить в GitHub Secrets в base64 + пароли/alias, **никогда не коммитить в git**!).
     - **Windows-установщик:** **Inno Setup** (`.exe`).
   - Триггер CI на push / PR в `main`:
     - На PR в `main`: прогон тестов/линтеров и проверочная сборка APK + Windows-установщика.
     - На push / merge в `main`: инкремент версии (SemVer тег), сборка Docker-образа сервера, подписанного Android APK и Windows-установщика (Inno Setup `.exe`), генерация `SHA256SUMS`, публикация в **GitHub Releases**.
     - Приложения на Android и Windows видят новый релиз в GitHub Releases, предлагают обновиться (баннер/кнопка «Обновить»), скачивают, проверяют SHA-256 и запускают установку.

---

## 2. Что уже сделано и проверено

### 2.1 Зависимые репозитории
- **`C:\Programming\OxwaldApi`** (`https://github.com/DesCaldnd/OxwaldApi`, ветка `master`, коммит `dd3f003`):
  - Обновлён дефолтный URL-префикс `/id` → `/pass` в Go (`go/auth/jwks.go`), Dart (`dart/oxwald_auth`), документации и тестах.
  - Пройдены все Go- и Dart-тесты, изменения запушены в `origin/master`.
- **`C:\Programming\OxwaldDesign`** (`https://github.com/DesCaldnd/OxwaldDesign`, ветка `master`):
  - Проинспектированы API: `OxwaldTheme`, `OxwaldAccents.id`, `OxwaldScaffold`, `OxwaldAdaptiveModal`, `OxwaldDensity`, `OxwaldSsoButton`, `OxwaldContextSwitcher`, `OxwaldUpdateBanner`, `OxwaldOfflineBanner`, `OxwaldDropzoneOverlay`, `OxwaldQrCard`, `OxwaldFingerprintBox`, `OxwaldStackedBarChart`, `OxwaldMetricTile`, `OxwaldTable` и др.
  - Проверен `.github/workflows/ci.yml`: метка раннера `oxwald-k3s`, `subosito/flutter-action@v2`.

### 2.2 Репозиторий `OxwaldPass`
- Ремоут переключён на `https://github.com/DesCaldnd/OxwaldPass.git`.
- Вычищены все внутренние/личные упоминания из `OVERALL_PLAN.MD`, `docs/*.md`, `design/*`.
- Создана чистая orphan-история на ветке `main` (`9d42f8c`), ветка `master` удалена.
- Репозиторий переведён в `public`, включён Branch Protection на `main`.
- Текущая рабочая ветка: **`feat/phase-1`**.
- Созданы `.gitignore`, `LICENSE` (MIT), `README.md`.

### 2.3 Дизайн (согласован пользователем)
- `design/mockups.html` — 17 мобильных экранов (390×844), покрывающих 100% ТЗ.
- `design/desktop_mockups.html` — 7 десктопных экранов (1280×800) в стиле `OxwaldDesign` (`expanded`, сайдбар 240px, detailPane 340px, Dropzone, System Tray, 1-клик Desktop IPC SSO).

### 2.4 Go-сервер (`server/`) — полностью реализован и покрыт тестами
- Модуль: `github.com/DesCaldnd/OxwaldPass/server` (`go 1.26.0`, локальный бинарник `C:\sdk\go1.24.2\bin\go.exe` с `GOTOOLCHAIN=auto`, зависимость `github.com/DesCaldnd/OxwaldApi/go v0.0.0-20261203212842-dd3f00324040`).
- Реализованные пакеты (15/15 пакетов проходят `go vet ./...`, `go build ./cmd/oxwaldpass` и `go test -count=1 ./...`):
  - `server/internal/config` — env-конфигурация (`LISTEN_ADDR`, `ISSUER_URL`, `PULSE_URL`, `NTFY_URL`, `NOTIFY_BOT_URL`, `DATABASE_URL`, `HDD_STORAGE_DIR`, `REDIS_URL`, квоты, TTL).
  - `server/internal/db` — встроенная SQL-миграция PostgreSQL 17 (`001_init.sql`: все 22 основные таблицы из ТЗ + 4 таблицы OIDC/QR/Device, жёсткий инвариант `family_members(user_id PK)`), идемпотентный раннер миграций, UUIDv7.
  - `server/internal/storage` — `BlobStore` + `LocalHDDStore` (атомарная запись + защита от path traversal) для хранения Vault blobs и релизов на RAID1 HDD.
  - `server/internal/auth` — Argon2id, TOTP 2FA (RFC 6238) + 10 backup codes, Ed25519 JWKS/JWT (перекрёстно проверено с `OxwaldApi/go/auth`), `OfflinePassport` (30д), `RevocationHub`, QR + Number Matching (`idv1.AuthServiceServer`), WebAuthn/Passkeys.
  - `server/internal/oidc` — OIDC Discovery, JWKS, PKCE `S256`, Refresh Token Rotation (180д sliding), Device Flow (RFC 8628), строгая изоляция `ECOSYSTEM` vs `EXTERNAL` (`invalid_scope`), `/revoke`, `/userinfo`.
  - `server/internal/registration` — режимы `INVITE_ONLY | APPROVAL_QUEUE | CLOSED`, инвайты `OXW-XXXX` + ссылки + авто-добавление в Семью/Команду, очередь заявок.
  - `server/internal/users` — `idv1.UserServiceServer`.
  - `server/internal/groups` — `idv1.GroupsServiceServer` (жёсткий инвариант max 1 Семья + 0..N Команд).
  - `server/internal/devices` — `idv1.DevicesServiceServer` (подписанный Ed25519 бандл ключей, P2P discovery stream).
  - `server/internal/apps` — `idv1.AppsServiceServer` (`AppManifest`, SemVer `CheckUpdates`, `PublishRelease` + HDD/GitHub URLs).
  - `server/internal/pulse` — `PulseIngestServiceServer` + `PulseQueryServiceServer` + фоновый 3-уровневый **Quota Pruner** (`USER -> APP -> GLOBAL`, порог 90% → очистка до 75% с сохранением `pulse_daily_agg`).
  - `server/internal/vault` — `idv1.VaultServiceServer` (streaming, optimistic locking `expected_version`, квота пользователя, хранение на HDD).
  - `server/internal/ecosystem` — `NotifyServiceServer` (`ntfy` + 30s fallback в `notify-bot`), `ActivityServiceServer`, `ActionServiceServer` (шина `Event → Action` + `ResolveFileHandler`).
  - `server/internal/web` — встроенные (`embed`) HTML-шаблоны в стиле `OxwaldDesign` (`/pass/login`, `/pass/register`, `/pass/consent`, `/pass/device`, `/pass/admin`, `/pulse`) + JSON REST API (`/pass/api/v1/*`) + `/healthz`, `/readyz`.
  - `server/cmd/oxwaldpass` — единый бинарник (HTTP + gRPC `h2c` на одном порту `:8080`), CLI `serve`, `migrate`, `bootstrap-owner`, `healthcheck`.
  - `server/Dockerfile` — multi-stage build (`golang:1.26-alpine` → `distroless/static-debian12:nonroot`).
  - `server/AGENTS.md` — документация модулей сервера.

---

## 3. Что осталось сделать в следующей сессии

### Шаг 1. Flutter-клиент хаба (`client/` — Android + Windows + Linux)
Реализовать мультиагентно (сначала каркас `client/lib/core/`, затем параллельные субагенты по фичам + widget/unit тесты):
1. **Каркас (`client/`):**
   - `pubspec.yaml`: `oxwald_design` (git `DesCaldnd/OxwaldDesign`, `ref: master`) + `oxwald_proto`, `oxwald_auth`, `oxwald_pulse`, `oxwald_vault`, `oxwald_intents`, `oxwald_p2p` (git `DesCaldnd/OxwaldApi`, `ref: master`).
   - Android (`ru.oxwald.pass`): Intent-фильтры (`ru.oxwald.pass.ACTION_SSO_AUTH`, `oxwald-pass://`, Share Sheet `ACTION_SEND*`), `REQUEST_INSTALL_PACKAGES`, `<queries>` для `ru.oxwald.*`, конфиг подписи через env vars (`KEYSTORE_PATH`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) без секретов в git.
   - Windows: название `OxwaldPass`, окно 1280×800, Named Pipe SSO-брокер (`\\.\pipe\oxwald-pass-sso`), скрипт Inno Setup (`client/windows/installer/oxwaldpass.iss`).
   - Модуль самообновления с **GitHub Releases** (`DesCaldnd/OxwaldPass/releases/latest`): сравнение SemVer, выбор ассета (`.apk` / `.exe`), скачивание с прогрессом, проверка `SHA256SUMS`, запуск установки.
2. **Экраны (строго по согласованным `design/mockups.html` и `design/desktop_mockups.html` на `OxwaldDesign`):**
   - Вход и регистрация (Passkey / пароль + 2FA TOTP / QR-сканер + Number Matching / инвайт-код / заявка — аналогично Web UI на телефоне и ПК).
   - 1-клик SSO BottomSheet/Dialog (`ECOSYSTEM`) + OAuth Consent (`EXTERNAL`).
   - Главная / Хаб (`ActivityCard`, лаунчер установленных приложений в 1 клик, баннер обновлений → экран **Центр обновлений**, который также доступен из раздела «Я»).
   - `OxwaldPulse` (контекст `Личное / Семья / Команда`, фильтры, стек-график, карточки по `pulse_view_spec`, Wrapped, квоты).
   - Лента уведомлений с интерактивными действиями + конструктор правил `Event → Action`.
   - Устройства и сессии (отпечаток Ed25519, статус `OfflinePassport`, отзыв).
   - Личный кабинет «Я» (профиль/email, Семья 1 из 1 / Команды + инвайты `OXW-XXXX` и QR, безопасность + мастер 2FA TOTP, E2E Sync Vault, подключённые приложения, оформление, переход в Центр обновлений, **Админка владельца**).
   - Android Share Sheet и Desktop Dropzone + системный трей.
   - `client/AGENTS.md` и корневой `AGENTS.md`.

### Шаг 2. CI/CD на ARC-раннерах (`oxwald-k3s`) и GitHub Secrets
1. Загрузить Android keystore из `C:\Users\ivanl\.android\keystores\oxwald` в GitHub Secrets репозитория `DesCaldnd/OxwaldPass` (base64 + пароли + alias — проверить содержимое папки перед загрузкой).
2. Создать `.github/workflows/ci.yml` и `.github/workflows/release.yml` на `runs-on: oxwald-k3s`:
   - **PR в `main`:** Go vet/test/build, Flutter analyze/test, проверочная сборка APK и Windows-установщика (или проверка сборки).
   - **Push / Merge в `main`:** автоинкремент SemVer-тега, сборка и пуш Docker-образа сервера (GHCR `ghcr.io/descaldnd/oxwaldpass` или локальный registry / загрузка в k3s), сборка подписанного Android APK и Windows-установщика Inno Setup (`.exe` — учесть, если `oxwald-k3s` это Linux-под, можно собирать Windows-установщик на `windows-latest` или через Wine/InnoSetup/cross-build — уточнить возможности раннера `oxwald-k3s`!), подсчёт `SHA256SUMS`, публикация в **GitHub Releases**.
   - Проверить, что клиент видит релиз на GitHub Releases и предлагает обновиться.

### Шаг 3. Деплой в k3s на `oxwald@oxwald.ru`
1. Создать манифесты в `deploy/k3s/` (без секретов в git):
   - Namespace `oxwaldpass`
   - PostgreSQL 17 (`StatefulSet` + PVC `local-path` на SSD)
   - `oxwaldpass` server (`Deployment`, PVC `hdd` на RAID1 для `/mnt/hdd/oxwaldpass` под Vault и релизы, env vars, liveness/readiness `/healthz` & `/readyz`, resource limits)
   - `ntfy` (`Deployment` + PVC `local-path` + конфиг под `https://oxwald.ru/ntfy`)
   - Traefik `Ingress` + StripPrefix middlewares для:
     - `https://oxwald.ru/pass` → `oxwaldpass:8080` (`h2c`)
     - `https://oxwald.ru/pulse` → `oxwaldpass:8080` (`h2c`)
     - gRPC префиксы `/oxwald.id.v1.`, `/oxwald.pulse.v1.`, `/oxwald.ecosystem.v1.` → `oxwaldpass:8080` (`h2c`)
     - `https://oxwald.ru/ntfy` → `ntfy:80`
2. Создать Kubernetes Secrets прямо в кластере, задеплоить, выполнить `oxwaldpass bootstrap-owner`, проверить:
   - `https://oxwald.ru/pass/.well-known/openid-configuration`
   - `https://oxwald.ru/pulse`
   - `https://oxwald.ru/ntfy`
   - Потребление RAM `<= 150 МБ` в простое
   - Все 8 критериев приёмки из `docs/TZ-OXWALD-ID.md`.

### Шаг 4. Финализация и уборка
1. Удалить `HANDOFF.md` и любые временные файлы.
2. Проверить отсутствие секретов во всём репозитории.
3. Открыть Pull Request из `feat/phase-1` в `main` для слияния владельцем `DesCaldnd`.

---

## 4. Полезные пути в локальном окружении
- Рабочий репозиторий: `C:\Programming\OxwaldPass` (ветка `feat/phase-1`)
- Соседние репозитории (для справки): `C:\Programming\OxwaldApi`, `C:\Programming\OxwaldDesign`
- Go: `C:\sdk\go1.24.2\bin\go.exe` (автоматически использует кэшированный Go 1.26.0)
- Flutter / Dart: `C:\sdk\flutter\bin\flutter.bat`, `C:\sdk\flutter\bin\dart.bat`
- Android SDK: `C:\sdk\Adnroid`, Java 17: `C:\sdk\java17`
- Android Keystore для подписи релизных APK: `C:\Users\ivanl\.android\keystores\oxwald`
- Кластер k3s: `ssh -o BatchMode=yes oxwald@oxwald.ru "sudo -n k3s kubectl ..."`

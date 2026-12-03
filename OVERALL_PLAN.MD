# Общий план разработки экосистемы Oxwald

Этот документ задаёт порядок реализации всех репозиториев и приложений экосистемы — от фундаментальных библиотек и хаба до дочерних приложений (по возрастанию зависимостей между ними) и финального обновления сайта `oxwald.ru`.

Подробные технические задания:
- [docs/TZ-ARCHITECTURE.md](docs/TZ-ARCHITECTURE.md) — архитектура 3 репозиториев, манифесты, тиры `ECOSYSTEM` / `EXTERNAL`, стандарт `AGENTS.md`
- [docs/TZ-OXWALD-API.md](docs/TZ-OXWALD-API.md) — контракты Protobuf, Go SDK, Dart SDK, 1-клик SSO, офлайн-паспорт
- [docs/TZ-OXWALD-DESIGN.md](docs/TZ-OXWALD-DESIGN.md) — дизайн-система `OxwaldDesign` и Storybook-приложение
- [docs/TZ-OXWALD-ID.md](docs/TZ-OXWALD-ID.md) — сервер и хаб `OxwaldPass` + `OxwaldPulse`
- [docs/TZ-INTEGRATIONS.md](docs/TZ-INTEGRATIONS.md) — отдельные ТЗ на интеграцию для каждого приложения и сайта `oxwald.ru`

---

## Фаза 0. Фундамент (можно выполнять параллельно)

### 0.1 `OxwaldApi`
- Описать Protobuf-контракты (`oxwald/id/v1`, `oxwald/pulse/v1`, `oxwald/ecosystem/v1`) и настроить генерацию `buf` для Go и Dart.
- Реализовать Go SDK: `go/auth` (JWT + JWKS-кэш + стрим отзывов), `go/pulse`, `go/p2p`, `go/notify`, тестовые моки.
- Реализовать Dart/Flutter SDK:
  - `oxwald_auth` (1-клик SSO на Android/Desktop, QR + number matching, Passkeys, `OfflinePassport`);
  - `oxwald_pulse` (офлайн-очередь событий), `oxwald_vault` (AES-256-GCM), `oxwald_intents` (открытие форматов и действия), `oxwald_p2p`;
  - общий модуль проверки и установки обновлений с **GitHub Releases** (с проверкой SHA-256 / подписи).
- Написать модульные `AGENTS.md` в каждом пакете и подготовить репозиторий к публикации.

### 0.2 `OxwaldDesign`
- Реализовать базовую палитру экосистемы (`#0F0C1D` / `#1C1640`), систему акцентов переднего плана (`OxwaldAccentTheme` + пресеты всех приложений + `fromSeed`), встроенные шрифты `Onest` и `JetBrains Mono`.
- Реализовать адаптивные раскладки (`OxwaldScaffold`, `OxwaldAdaptiveModal`, `OxwaldDensity` для Android и Desktop) и библиотеку общих и экосистемных виджетов (`OxwaldSsoButton`, `OxwaldContextSwitcher`, `OxwaldUpdateBanner`, `OxwaldDropzoneOverlay` и др.).
- Сделать интерактивное **Storybook-приложение** (Android + Desktop + Web-сборка) для просмотра **каждого виджета с настраиваемыми параметрами (knobs)**, переключением акцентов, плотности (`touch` / `desktop`) и брейкпоинтов (`compact` / `medium` / `expanded`).
- Настроить golden-тесты, написать модульные `AGENTS.md` в каждом каталоге и подготовить репозиторий к публикации.

---

## Фаза 1. Ядро экосистемы: `OxwaldPass` + `OxwaldPulse`

1. **Сервер (`Go` + `PostgreSQL 17` + `ntfy`):**
   - OIDC/OAuth 2.1, Passkeys, QR + number matching, опциональный 2FA (TOTP), Device Flow, тиры `ECOSYSTEM` vs `EXTERNAL`, обязательный `email`, долгоживущие сессии (sliding 180 дней) + `OfflinePassport` (30 дней).
   - Групповая модель (**максимум 1 Семья + сколько угодно Команд**), удобное ограничение регистрации (`INVITE_ONLY` / `APPROVAL_QUEUE` / `CLOSED` прямо из UI, без логов сервера).
   - Реестр устройств, X25519 key directory, P2P discovery, E2E Sync Vault, единая лента уведомлений (self-hosted `ntfy` + fallback `notify-bot`), шина `Event → Action` и `ActivityCard`.
   - **OxwaldPulse:** приём/выдача статистики + автоочистка по **3 одновременным лимитам объёма** (глобальный, на приложение, на пользователя).
   - Деплой в k3s под `https://oxwald.ru/pass`, `https://oxwald.ru/pulse`, `https://oxwald.ru/ntfy`.
2. **Клиент хаба (Flutter Android + Desktop):**
   - Все экраны по `design/mockups.html` + адаптация под Desktop (сайдбар, трей, Dropzone), детекция установленных приложений экосистемы и запуск в 1 клик (как в Yandex Go), локальный SSO-брокер (Android Intent / Desktop IPC).
3. **Эталонный релизный конвейер:**
   - Подготовка репозитория к публикации (аудит секретов, `README.md`, `LICENSE`, `AGENTS.md`).
   - CI (GitHub Actions / ARC): автосборка подписанного APK + Desktop-установщиков (`.AppImage`/`.deb`, `.exe`, `.dmg`) → публикация в GitHub Releases.
   - Проверка самообновления `OxwaldPass` по кнопке «Обновить» с GitHub Releases.

---

## Фаза 2. Стандартный конвейер для каждого приложения

Каждое приложение экосистемы проходит единый набор из 6 шагов:
1. **Переход на `OxwaldDesign`:** единый фон экосистемы + индивидуальный акцент переднего плана + адаптивность под целевые платформы.
2. **Авторизация и `OxwaldApi`:** обязательный вход через `OxwaldPass` (1-клик SSO + `OfflinePassport`), `go/auth` на бэкенде, подключение `OxwaldPulse` и (где применимо) `E2E Sync Vault`, `ActivityCard`, `AppManifest`.
3. **Специфические интеграции приложения:** групповой контекст, форматы файлов, события `Event → Action` и кросс-связки.
4. **Автосборка установщиков в CI:** workflow GitHub Actions / ARC под все платформы приложения + публикация артефактов и контрольных сумм в GitHub Releases.
5. **Обновление через кнопку в приложении:** подключение `OxwaldUpdateBanner` с проверкой и установкой релизов с GitHub Releases.
6. **Подготовка репозитория к публикации:** аудит на секреты/ключницы/личные конфиги, актуальные `README.md`, `LICENSE`, `AGENTS.md`.

---

## Фаза 3. Очередь приложений (от наименее зависимых к связанным)

| № | Приложение | Почему на этом месте | Ключевые интеграции |
|---|---|---|---|
| **1** | **OxwaldFood** | Не зависит от других приложений — лучший «пилот» для обкатки `go/auth`, Flutter SSO, Семьи и CI APK | Замена `AuthService` на `OxwaldPass`, общий холодильник/списки Семьи, уведомления с кнопкой «В список покупок», Pulse |
| **2** | **OxwaldIBook** | Автономное мобильное приложение; нужно раньше `OxwaldBuffer` для открытия `.oxibook` | `OxwaldDesign` (коралл), `OfflinePassport`, регистрация `.oxibook`/`.epub` в `AppManifest`, закладки в Vault, «Продолжить», Pulse |
| **3** | **OxwaldPlayer** | Автономный плеер; готовит приём книг и прямой аудиопоток для `ABook`, `Torrent` и `Audio` | `OxwaldDesign`, `OfflinePassport`, бэкап SQLite в Vault, «Продолжить», Pulse, локальный IPC прямого аудиопотока для `OxwaldAudio` |
| **4** | **OxwaldLink (OxL)** | Независимый CLI/компилятор, минимальный объём интеграции | `oxl login` через Device Flow (`oxwald.ru/pass/device`), системный keyring, проверка автосборки релизов |
| **5** | **OxwaldTorrent** | Транспорт больших файлов — нужен готовым до связок с `Buffer` и `ABook` | Полный редизайн на `OxwaldDesign`, Device Flow для воркеров, кластеры **Семья/Команды** с правами на диск, доставка аудио/книг в `Player`/`IBook`, Pulse |
| **6** | **OxwaldBuffer** | Опирается на уже готовые `IBook`, `Player` и `Torrent` | Ребрендинг + `OxwaldDesign`, неймспейсы **Семья/Команды** + X25519 ключи из `OxwaldPass`, открытие `.oxibook` в `OxwaldIBook` и аудио в `Player`, эскалация крупных файлов и `magnet:` в `OxwaldTorrent`, Pulse |
| **7** | **OxwaldABook** | Desktop-приложение; к этому шагу уже работают `Torrent` и `Player` | `OxwaldDesign` (Desktop), статус генерации в «Продолжить», событие `abook.book_ready` → автодоставка через `OxwaldTorrent` в `OxwaldPlayer`, профили в Vault, Pulse |
| **8** | **OxwaldAudio** *(Oxwald Connect)* | Новый проект с нуля поверх готовых `OxwaldPass` и `OxwaldPlayer` | Изначально на `OxwaldDesign` + `OxwaldApi`, автодоверие устройств и P2P discovery через `OxwaldPass`, профили в Vault, прямая связка с `OxwaldPlayer` (поток, перенос, режим «Ночь»), Pulse |
| **9** | **OxwaldChat** *(отложенно)* | Запускается последним на обкатанной экосистеме | `OxwaldDesign`, профили/Семья/Команды из `OxwaldPass`, единый `ntfy`, Pulse |

---

## Фаза 4. Витрина `oxwald.ru`

- Обновить главную страницу `https://oxwald.ru/` в стиле `OxwaldDesign`: каталог всех приложений экосистемы, ссылки на `https://oxwald.ru/pass`, `https://oxwald.ru/pulse`, документацию `OxL` и GitHub Releases.
- Проверить маршрутизацию Traefik/Ingress для всех префиксов `oxwald.ru/*`.

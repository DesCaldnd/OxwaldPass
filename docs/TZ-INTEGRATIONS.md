# ТЗ по интеграции приложений экосистемы Oxwald и сайта `oxwald.ru`

**Важно для агентов:** этот документ содержит отдельные технические задания для каждого существующего и планируемого приложения. Каждая секция самодостаточна — её можно передать агенту в соответствующем репозитории. Изменения в коде других приложений в рамках репозитория `OxwaldPass` не производятся.

Перед началом работы в любом приложении агент обязан прочитать модульные `AGENTS.md` в репозиториях **`OxwaldApi`** и **`OxwaldDesign`**.

---

## Общий чеклист для всех Flutter-приложений экосистемы

1. Подключить `oxwald_design` (`OxwaldDesign`) — заменить локальную тему на `OxwaldTheme` с индивидуальным `OxwaldAccentTheme`, использовать `OxwaldScaffold` и общие виджеты.
2. Подключить `oxwald_auth` (`OxwaldApi`) — **требовать аккаунт OxwaldPass** в новых версиях (1-клик SSO на устройстве + QR + Passkey/пароль fallback), использовать `OfflinePassport` для автономной работы без сети.
3. Зарегистрировать `AppManifest` в `OxwaldPass` (`tier = ECOSYSTEM`, иконка, `accent_hex`, `android_package` / `uri_scheme`, `file_handlers`, `emitted_events`, `supported_actions`, `pulse_view_spec`).
4. Подключить `oxwald_pulse` (клиент) и/или `go/pulse` (бэкенд) для отправки метрик.
5. В Go-бэкендах подключить `go/auth` (gRPC/HTTP JWT + JWKS + `SubscribeRevocations`).
6. В CI (GitHub Actions / ARC) добавить шаг публикации релиза в `OxwaldPass` (`PublishRelease` с SHA-256 и подписью Ed25519).

---

## 1. OxwaldFood

- **Акцент в `OxwaldDesign`:** `OxwaldAccents.food` (`#9F67FF`), Android (`compact`).
- **Переход на `OxwaldDesign`:**
  - Заменить `lib/core/theme/oxwald_theme.dart` на `OxwaldTheme.dark(accent: OxwaldAccents.food)`.
  - Перевести карточки продуктов, списки покупок, шторки и переключатели на `OxwaldCard`, `OxwaldGroupedList`, `OxwaldAdaptiveModal`.
  - Добавить `OxwaldContextSwitcher` в шапку: переключение между **Личным пространством** и **Семьёй**.
- **Авторизация (`server/` + `mobile/`):**
  - В `server/`: удалить собственный single-owner `AuthService` (пароль и pairing codes) и подключить `go/auth` из `OxwaldApi`.
  - В БД `OxwaldFood`: добавить колонку `scope_type` (`USER | FAMILY`) и `scope_id` (UUID) к таблицам инвентаря и списков покупок. Пользователи одной Семьи видят и редактируют общий холодильник и списки покупок.
  - В `mobile/`: вход в 1 клик через `OxwaldSsoButton`; при отсутствии сети работает локальный SQLite + `OfflinePassport`.
- **Уведомления и `Event → Action`:**
  - Заменить локальные уведомления о сроках годности на отправку через `go/notify` (с действием `food.shopping.add` прямо в кнопке уведомления «В список покупок»).
  - Объявить в `AppManifest`: `supported_actions: ["food.shopping.add", "food.scan_barcode"]`, `emitted_events: ["food.item_expiring", "food.item_depleted"]`.
- **OxwaldPulse:**
  - Метрики: `food.units_consumed` (`COUNT`), `food.units_wasted` (`COUNT`), `food.scans_completed` (`COUNT`), `food.estimated_saved_rub` (`COUNT`, с `group_id` для семейной статистики).

---

## 2. OxwaldPlayer

- **Акцент в `OxwaldDesign`:** `OxwaldAccents.player` (`#A79BFF`, для раздела аудиокниг — вторичный янтарный `#FFB86B`), Android.
- **Переход на `OxwaldDesign`:**
  - Привести токены из `docs/design/DESIGN.md` к `OxwaldTheme.dark(accent: OxwaldAccents.player)`, оставив фирменный градиент экрана плеера и тёплый подтон экрана аудиокниги (`bgBook`) как локальные расширения.
- **Авторизация и Офлайн:**
  - Требовать вход через `OxwaldPass` при первом запуске (1 клик SSO).
  - Полная автономность в дороге и метро за счёт `OfflinePassport` (30 дней без контакта с сервером).
- **E2E Sync Vault (`oxwald_vault`):**
  - Периодический (по Wi-Fi / на зарядке) зашифрованный бэкап SQLite-базы (`drift`): история прослушиваний, плейлисты, позиции аудиокниг, пользовательские теги и настройки эквалайзера. Восстановление в 1 клик на новом телефоне.
- **OxwaldPulse:**
  - Отправка событий/агрегатов через `oxwald_pulse`: `player.listen_sec` (`DURATION_SEC`, теги: `type=music|audiobook`), `player.tracks_played` (`COUNT`), `player.top_artist` (`LABEL`).
- **Карточки «Продолжить» и `Event → Action`:**
  - Публиковать `ActivityCard` при активной аудиокниге/плейлисте (`title`, `subtitle`, `progress`, `deep_link: oxwald-player://open/book/<id>`).
  - В `AppManifest`: `file_handlers: [".mp3", ".flac", ".m4b", ".opus"]`, `supported_actions: ["player.import_audio_dir", "player.play_uri"]`.
- **Тесная интеграция с `OxwaldAudio` (Oxwald Connect):**
  - `OxwaldPlayer` выступает **управляемым источником аудио** для `OxwaldAudio`:
    1. Экспортирует локальный IPC/плагин-интерфейс (на Android через bound service / локальный сокет с проверкой подписи APK) для передачи декодированного PCM-потока напрямую в `OxwaldAudio` **без системного `AudioPlaybackCapture`** (что обходит ограничения Android/ColorOS и исключает захват лишних системных звуков).
    2. Поддерживает команды управления от `OxwaldAudio`: `pause`, `resume`, `set_output_route`, `apply_av_delay_ms`.
    3. При срабатывании правила «Ночь» в `OxwaldAudio` (отключились наушники) `OxwaldPlayer` получает мгновенную команду паузы и не выводит звук в динамик телефона.
    4. При «Переносе прослушивания» на ПК или другие наушники `OxwaldPlayer` продолжает воспроизведение без перезапуска трека/главы.

---

## 3. OxwaldAudio (Oxwald Connect)

- **Репозиторий:** `github.com/DesCaldnd/OxwaldAudio` (пока на стадии ТЗ `Oxwald-Connect-TZ.md`).
- **Акцент в `OxwaldDesign`:** `OxwaldAccents.audio` (`#38BDF8`), Android + Windows + macOS (+ Linux в перспективе).
- **Дизайн-система:**
  - Изначально строить UI на `OxwaldDesign`: на Desktop — `OxwaldScaffold` с матрицей маршрутов (строки = источники, столбцы = выходы), на Android — компактный список маршрутов выбранного источника/выхода и быстрое переключение профилей («Работа», «Игры», «Кино вдвоём», «Музыка дома», «Ночь»).
- **Интеграция с `OxwaldPass` (аккаунт, устройства, P2P):**
  - В новых версиях требовать аккаунт `OxwaldPass` (1-клик SSO) с сохранением **полной работоспособности в LAN при отключённом интернете** (через `OfflinePassport` и локальный кэш ключей устройств).
  - **Доверие устройств без ручной сверки:** вместо ручного QR-сопряжения своих устройств использовать `devices.ListGroupDeviceKeys` из `OxwaldApi` — все устройства пользователя (и, по разрешению, Семьи/Команды для режима «Кино вдвоём») автоматически доверяют друг другу по подписанным Ed25519-ключам.
  - **Discovery / Rendezvous:** использовать `go/p2p` / `oxwald_p2p` (`PublishP2PEndpoint`, `WatchGroupPeers`) в `OxwaldPass` как опциональный сервер обнаружения для межсетевых подключений (этап 3 ТЗ `OxwaldAudio`), не мешая работе mDNS в LAN.
  - **Синхронизация профилей:** хранить профили маршрутизации и калибровки задержек Bluetooth-гарнитур в `E2E Sync Vault` (`slot_key: audio_profiles`).
- **Тесная интеграция с `OxwaldPlayer`:**
  - Обнаруживает установленный `OxwaldPlayer` на Android и предлагает его как первоклассный источник «OxwaldPlayer (прямой поток)» в матрице маршрутов.
  - Реализует протокол прямого аудиопотока и управления (пауза в режиме «Ночь», перенос выхода без обрыва, передача метаданных трека в панель управления).
- **OxwaldPulse:**
  - Метрики: `audio.session_sec` (`DURATION_SEC`, теги: `mode=lan|relay`, `profile`), `audio.active_routes_count` (`COUNT`), `audio.sync_p95_ms` (`RATIO`).

---

## 4. RemoteBuffer → OxwaldBuffer

- **Ребрендинг:** переименовать клиентское название в **OxwaldBuffer** (сохранив обратную совместимость конфигурации на этапе миграции).
- **Акцент в `OxwaldDesign`:** `OxwaldAccents.buffer` (`#7C86FF`), Android + iOS + Linux + Windows + macOS.
- **Переход на `OxwaldDesign`:**
  - Заменить кастомные токены из `design/DESIGN.md` на `OxwaldTheme.dark(accent: OxwaldAccents.buffer)` (главные принципы сохраняются: две кнопки «Вставить» / «Скопировать» всегда на виду, на ПК — работа в фоне и трей).
  - Добавить `OxwaldContextSwitcher` в шапку: переключение неймспейсов **Личный / Семья / Команда X** (цвет неймспейса/группы подсвечивает пилюлю в шапке).
- **Авторизация, Семья/Команды и E2E-ключи:**
  - Заменить собственный `AuthService` (пароль неймспейса) на `OxwaldPass` (`go/auth` + `oxwald_auth`).
  - Неймспейсы автоматически привязаны к: личному аккаунту, Семье (если есть) и каждой Команде с правом `buffer:use`.
  - Распространение ключей AES-256-GCM между устройствами группы через `ListGroupDeviceKeys` (X25519 ключи из `OxwaldPass`). При получении события из `SubscribeRevocations` (отозвано устройство или человек удалён из Команды/Семьи) — автоматическая ротация эпохи ключей (`CreateEpoch`). Сервер `OxwaldPass` и сервер `OxwaldBuffer` по-прежнему никогда не видят открытых ключей и содержимого.
- **Открытие поддерживаемых форматов в приложениях экосистемы:**
  - В ленте файлов `OxwaldBuffer` при клике на скачанный файл вызывать `OxwaldIntents.openFile(localPath, mimeType)` из `OxwaldApi`:
    - `.oxibook`, `.epub`, `.fb2` → сразу открывается в **OxwaldIBook**;
    - `.mp3`, `.flac`, `.m4b` → сразу открывается в **OxwaldPlayer**;
    - `.torrent` → сразу передаётся в **OxwaldTorrent**;
    - неизвестный формат → системный выбор приложения ОС.
- **Тесная интеграция с `OxwaldTorrent` (разделение ролей и бесшовные переходы):**
  - **Чёткая граница ответственности:**
    - `OxwaldBuffer` — мгновенная E2E-доставка **текста, скриншотов, ссылок и небольших файлов** (по умолчанию до 25–50 МБ) через сервер/LAN, синхронизация буфера обмена `Ctrl+C / Ctrl+V`.
    - `OxwaldTorrent` — надёжная P2P/кластерная доставка **больших файлов, папок, медиа, аудиокниг, архивов** с докачкой, проверкой хэшей, выбором хранилища (сервер/ПК/телефон) и контролем трафика.
  - **Сценарии связки (через `oxwald_intents` и `Event → Action`):**
    1. *Эскалация крупного файла:* пользователь кидает в `OxwaldBuffer` файл/папку > лимита Buffer (например, 50 МБ) → Buffer предлагает в 1 клик «Передать через OxwaldTorrent в эту же группу (Личное / Семья / Команда)» → вызывает `torrent.share_local_path(path, group_id)` и кладёт в ленту Buffer компактную карточку-ссылку на задачу Torrent.
    2. *Распознавание `magnet:` в буфере:* если в буфере обмена появилась `magnet:`-ссылка, `OxwaldBuffer` показывает быструю кнопку «Скачать в OxwaldTorrent» (с текущим контекстом Семья/Команда).
    3. *Уведомление о готовности:* после доставки файла через Torrent пользователь может в 1 клик скопировать путь/ссылку в Buffer.
- **OxwaldPulse:**
  - Перенаправить `TelemetryService` в `OxwaldPulse`: `buffer.clips_pushed` (`COUNT`), `buffer.files_transferred_bytes` (`BYTES`), `buffer.direction` (`LABEL`: `desktop_to_mobile` и др., без содержимого клипов!).

---

## 5. OxwaldTorrent

- **Акцент в `OxwaldDesign`:** `OxwaldAccents.torrent` (`#5B8CFF`), Android + Linux + Windows + macOS + headless server worker.
- **Переход на `OxwaldDesign` (исправление текущего стиля):**
  - Полностью перевести UI (сейчас прототип в `docs/ui-prototype/index.html` отличается от остальной экосистемы) на `OxwaldTheme.dark(accent: OxwaldAccents.torrent)` и `OxwaldScaffold` (на Desktop — таблица задач + боковая панель деталей/хранилищ, на Android — компактные карточки задач).
- **Авторизация, Семья и Команды:**
  - В новых версиях требовать `OxwaldPass`: клиенты входят через 1-клик SSO, headless-воркеры (например, `oxwaldtorrent-0` в self-hosted k3s cluster) — через **Device Flow** и регистрируются как устройства типа `SERVER_WORKER`.
  - **Групповые кластеры:** пользователь переключается через `OxwaldContextSwitcher` между **Личным**, **Семейным** и **Командным** кластерами.
  - Права доступа из `team_app_permissions` / ролей Семьи: кто может добавлять задачи, кто может скачивать на своё устройство, кто имеет право **удалять физические копии с сервера** (например, в Семье роль `MEMBER` может скачивать, но не может чистить диск сервера).
  - Discovery узлов кластера — через `OxwaldApi` (`WatchGroupPeers` + `ListGroupDeviceKeys`).
- **Интеграции с `OxwaldBuffer`, `OxwaldABook`, `OxwaldPlayer`, `OxwaldIBook`:**
  - В `AppManifest`: `file_handlers: ["magnet:", ".torrent"]`, `supported_actions: ["torrent.add_magnet", "torrent.share_local_path"]`, `emitted_events: ["torrent.download_completed", "torrent.delivered_to_device"]`.
  - По завершении доставки на телефон проверяет содержимое (аудио → предлагает `player.import_audio_dir`, `.oxibook`/`.epub` → `ibook.import_book`) через шину `Event → Action`.
  - Публикует активные загрузки в `ActivityCard` («Продолжить» в хабе).
- **OxwaldPulse:**
  - Метрики: `torrent.downloaded_bytes` (`BYTES`), `torrent.uploaded_bytes` (`BYTES`), `torrent.lan_delivered_bytes` (`BYTES`), `torrent.share_ratio` (`RATIO`).

---

## 6. OxwaldABook

- **Акцент в `OxwaldDesign`:** `OxwaldAccents.abook` (`#F0A44B`), Windows + Linux (Desktop-PC с GPU).
- **Переход на `OxwaldDesign`:**
  - Обновить `app/` на `OxwaldTheme.dark(accent: OxwaldAccents.abook)` и `OxwaldScaffold` (`expanded` Desktop-плотность).
- **Авторизация:**
  - Вход через `OxwaldPass` (1-клик SSO через Desktop IPC или QR), при регистрации устройства помечать capability `gpu:cuda`.
- **Интеграция с `OxwaldPass`, `OxwaldTorrent` и `OxwaldPlayer`:**
  - Во время генерации книги обновляет `ActivityCard` (`title: <Название книги>`, `subtitle: гл. 12/24`, `progress`) — прогресс виден на телефоне в хабе `OxwaldPass`.
  - По завершении генерации (и прохождении ASR-проверки) эмитит событие `abook.book_ready` с путём к папке MP3 и метаданными + пуш в единую ленту.
  - Через правило `Event → Action` (настраиваемое пользователем в хабе) автоматически запускается цепочка: `OxwaldTorrent` забирает папку MP3 с ПК и доставляет на телефон → `OxwaldPlayer` импортирует её в раздел «Книги».
  - Бэкап настроенных профилей голосов и референсов (лёгкие метаданные/настройки) в `E2E Sync Vault`.
- **OxwaldPulse:**
  - Метрики: `abook.generated_audio_sec` (`DURATION_SEC`), `abook.chapters_completed` (`COUNT`), `abook.asr_error_rate` (`RATIO`).

---

## 7. OxwaldIBook

- **Акцент в `OxwaldDesign`:** `OxwaldAccents.ibook` (`#FB7185`, коралл), Android (телефон).
- **Дизайн и авторизация:**
  - Строится на `OxwaldDesign` (`OxwaldTheme.dark(accent: OxwaldAccents.ibook)`) и `oxwald_auth` (1-клик SSO + `OfflinePassport` для чтения в самолёте/метро).
- **Открытие `.oxibook` из `OxwaldBuffer` и Dropzone:**
  - В AndroidManifest регистрирует intent-filter на `.oxibook`, `.epub`, `.fb2` и в `AppManifest` объявляет `file_handlers: [".oxibook", ".epub", ".fb2"]`, `supported_actions: ["ibook.import_book"]`.
  - При клике на `.oxibook` в `OxwaldBuffer` или отправке через Share Sheet `OxwaldPass` книга импортируется и открывается в 1 клик.
- **E2E Sync Vault, «Продолжить» и Pulse:**
  - Синхронизация прогресса чтения, закладок и заметок через `oxwald_vault`.
  - Публикация текущей читаемой книги в `ActivityCard` («Продолжить»).
  - Метрики в `OxwaldPulse`: `ibook.reading_sec` (`DURATION_SEC`), `ibook.pages_read` (`COUNT`), `ibook.books_finished` (`COUNT`).

---

## 8. OxwaldLink (OxL)

- **Сфера интеграции:** CLI `oxl` (Linux / macOS) и сайт документации `oxwald.ru/link/`.
- **Авторизация CLI:**
  - Добавить подкоманду `oxl login` / `oxl logout` / `oxl whoami`, реализующую **Device Authorization Grant (RFC 8628)** против `https://oxwald.ru/pass/device`.
  - Пользователь запускает `oxl login` → получает короткий код `WDJB-MJHT` и QR/ссылку → подтверждает в приложении `OxwaldPass` на телефоне или в браузере → токен сохраняется в системный keyring (`libsecret` / Keychain).
  - Привязать CLI к контексту Команд (задел под приватный командный реестр пакетов OxL и удалённые кластеры).
- **OxwaldPulse (опционально):** opt-in счётчики сборок/компиляций (`oxl.builds_count`) без отправки исходного кода.

---

## 9. OxwaldChat (подготовка к будущему запуску)

- **Акцент в `OxwaldDesign`:** `OxwaldAccents.chat` (`#F472B6`), Android + Desktop.
- **План интеграции при активации проекта:**
  - Удалить локальную регистрацию/логин, подключить `go/auth` (`OxwaldApi`) на бэкенде и `oxwald_auth` на клиентах.
  - Использовать профили, аватары, Семью и Команды из `OxwaldPass` как основу для контактов и автоматических групповых чатов (семейный чат, чат команды).
  - Перевести пуш-уведомления о сообщениях и звонках LiveKit на общий self-hosted `ntfy` + единую ленту `OxwaldPass`.
  - Метрики в `OxwaldPulse`: `chat.messages_sent` (`COUNT`), `chat.call_duration_sec` (`DURATION_SEC`).

---

## 10. Сайт `oxwald.ru` (витрина экосистемы и маршрутизация)

### 10.1 Маршрутизация Traefik / Ingress на `oxwald.ru`
| Префикс URL | Сервис | Назначение |
|---|---|---|
| `https://oxwald.ru/` | `public-static` | Главная витрина экосистемы Oxwald |
| `https://oxwald.ru/pass` | `oxwaldpass` | OIDC Issuer, вход, согласие, QR/Device flow, личный кабинет, gRPC (`h2c`) |
| `https://oxwald.ru/pulse` | `oxwaldpass` | Веб-дашборд статистики `OxwaldPulse` и gRPC Ingest/Query |
| `https://oxwald.ru/ntfy` | `ntfy` | Self-hosted UnifiedPush брокер |
| `https://oxwald.ru/food` | `oxwaldfood` | API и веб-страницы `OxwaldFood` |
| `https://oxwald.ru/buffer/` | `buffer` | Страница и API `OxwaldBuffer` |
| `https://oxwald.ru/link/` | `oxl-docs` | Документация языка `OxL` |

### 10.2 Обновление главной страницы `https://oxwald.ru/`
- Перевести дизайн `oxwald.ru` на визуальный язык `OxwaldDesign` (тёмный фон `#0F0C1D` / `#1C1640`, шрифт `Onest`, карточки `#17142A`, акцент `#5EEAD4` + фирменные иконки приложений).
- Разделы главной страницы:
  1. **Шапка:** логотип `Oxwald`, кнопка «Войти в OxwaldPass» (`https://oxwald.ru/pass`) и быстрая ссылка на `OxwaldPulse` (`https://oxwald.ru/pulse`).
  2. **Приложения экосистемы:** карточки всех продуктов (`OxwaldPass`, `OxwaldPlayer`, `OxwaldFood`, `OxwaldBuffer`, `OxwaldTorrent`, `OxwaldAudio`, `OxwaldABook`, `OxwaldIBook`, `OxL`, `OxwaldChat (в разработке)`) с кратким описанием, поддерживаемыми платформами (Android / Desktop / Web) и ссылками на документацию или загрузку клиента (для авторизованных пользователей — переход в центр обновлений `OxwaldPass`).
  3. **Для разработчиков (опционально):** краткая справка по подключению сторонних OAuth 2.1 / OIDC приложений (`tier = EXTERNAL`) к `https://oxwald.ru/pass/.well-known/openid-configuration`.

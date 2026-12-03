# ТЗ: Репозиторий `OxwaldDesign` (Кроссплатформенная дизайн-система)

**Репозиторий:** `github.com/DesCaldnd/OxwaldDesign`  
**Пакет Flutter:** `oxwald_design`  
**Платформы:** Android, Linux, Windows, macOS (и Flutter Web при необходимости)  
**Визуальный эталон:** `OxwaldPass/design/mockups.html` и `OxwaldPlayer/docs/design/DESIGN.md`.

---

## 1. Философия и визуальный язык

1. **Единый фон экосистемы:** все приложения Oxwald используют общую глубокую фиолетово-тёмную палитру фонов и поверхностей (`#0F0C1D` с мягким верхним свечением `#1C1640`, карточки `#17142A`, контролы `#1F1B35`). Это сразу создаёт ощущение единой ОС/экосистемы.
2. **Индивидуальный акцент переднего плана:** каждое приложение передаёт свой `OxwaldAccentTheme` (кнопки CTA, активные табы, переключатели, прогресс-бары, выделения), а пользователь может в настройках `OxwaldPass` переключить режим на «Единый личный акцент во всех приложениях».
3. **Нативное удобство на каждой платформе:**
   - На **Android** — крупные зоны нажатия (52px), нижняя навигация, нижние шторки (`BottomSheet`), свайпы.
   - На **Desktop** (Linux / Windows / macOS) — компактная плотность (38–42px), левый сайдбар (`NavigationRail` / `Sidebar`), hover-эффекты, курсоры, диалоги по центру, контекстные меню ПКМ и клавиатурные сокращения (`Esc`, `Enter`, `Ctrl+K`, стрелки).
4. **Шрифты:** основной — `Onest` (встраивается в ассеты пакета `oxwald_design`, чтобы не зависеть от сети), моноширинный — `JetBrains Mono` (для кодов устройств, отпечатков ключей, CLI-кодов).

---

## 2. Система токенов (`lib/theme/`)

### 2.1 Базовая палитра (общая для всех приложений)

| Токен | Hex | Назначение |
|---|---|---|
| `bg` | `#0F0C1D` | Основной фон экрана |
| `bgGlow` | `#1C1640` | Радиальное свечение в верхней части экрана (опционально) |
| `surface1` | `#17142A` | Стандартные карточки, групповые списки, сайдбар |
| `surface2` | `#1F1B35` | Поля ввода, нейтральные кнопки, чипы, hover |
| `sheet` | `#1A1730` | Фон модальных шторок и диалогов |
| `sheetTile` | `#26213F` | Внутренние плитки и поля внутри шторок/диалогов |
| `divider` | `#2A2542` | Разделители строк (1px), рамки inset-карточек |
| `track` | `#2C2745` | Треки прогресс-баров, рамки неактивных полей |
| `outline` | `#4A4466` | Контуры чекбоксов, пунктирные рамки Dropzone |
| `grabber` | `#3A3552` | Хэндл шторки, выключенный switch |
| `textPrimary` | `#F2F1F5` | Основной текст и заголовки |
| `textSecondary` | `#D6D4DE` | Вторичный яркий текст, подписи полей |
| `textTertiary` | `#A9A5BC` | Подзаголовки, метаданные |
| `textMuted` | `#8A85A3` | Оверлайны, неактивные табы, оси графиков |
| `textDisabled` | `#6E6A85` | Недоступные элементы, шевроны |
| `ok` / `okTint` | `#3DD68C` / `#133429` | Онлайн, E2E, успех |
| `warn` / `warnTint` | `#FFB86B` / `#3A2E1C` | Предупреждения, скорый срок |
| `danger` / `dangerTint` | `#F87171` / `#3D1F23` | Ошибки, отзыв устройства, удаление |

### 2.2 Система акцентов переднего плана (`OxwaldAccentTheme`)

```dart
class OxwaldAccentTheme extends ThemeExtension<OxwaldAccentTheme> {
  final Color accent;       // Основной CTA, активная иконка, прогресс
  final Color accentStrong; // Градиент / нажатое состояние
  final Color accentLight;  // Текст/иконка на accentTint
  final Color accentTint;   // Фон tonal-кнопок, чипов, иконок-плиток
  final Color accentTint2;  // Подсветка выбранного элемента внутри sheet
  final Color onAccent;     // Контрастный текст на заливке accent
}
```

**Пресеты экосистемы (`OxwaldAccents`):**
- `OxwaldAccents.id` — мята (`#5EEAD4`, `onAccent: #06201C`, `tint: #143533`)
- `OxwaldAccents.player` — лаванда (`#A79BFF`, `onAccent: #0F0C1D`, `tint: #2A2448`)
- `OxwaldAccents.food` — фиолетовый (`#9F67FF`, `onAccent: #0F0C1D`, `tint: #281B47`)
- `OxwaldAccents.buffer` — индиго (`#7C86FF`, `onAccent: #0F0C1D`, `tint: #23284F`)
- `OxwaldAccents.torrent` — синий (`#5B8CFF`, `onAccent: #09132B`, `tint: #19284C`)
- `OxwaldAccents.abook` — янтарь (`#F0A44B`, `onAccent: #1A1206`, `tint: #3A2E1C`)
- `OxwaldAccents.ibook` — коралл (`#FB7185`, `onAccent: #24090F`, `tint: #3E1A24`)
- `OxwaldAccents.audio` — бирюзовый (`#38BDF8`, `onAccent: #071E2E`, `tint: #123147`)
- `OxwaldAccents.chat` — розовый (`#F472B6`, `onAccent: #240A19`, `tint: #3D1B30`)
- Плюс фабрика `OxwaldAccentTheme.fromSeed(Color base)` для произвольного пользовательского акцента с авторасчётом контраста WCAG AA (>= 4.5:1).

### 2.3 Радиусы и отступы
- Карточки / групповые списки: `18px` (`OxwaldRadius.card`).
- Плитки / поля ввода / малые кнопки: `14px` (`OxwaldRadius.tile`).
- Основные кнопки: `16px` (`OxwaldRadius.button`).
- Модальные шторки: `28px` сверху; диалоги на Desktop: `22px`.
- Сетка отступов: кратная 4 (`4, 8, 12, 16, 20, 24`).

---

## 3. Адаптивность и раскладки (`lib/layout/`)

Брейкпоинты (`OxwaldBreakpoint`):
- `compact`: ширина `< 600dp` (телефоны, узкие окна) → **BottomNav** + вертикальные карточки + `BottomSheet`.
- `medium`: `600dp .. 1024dp` (планшеты, половина экрана ПК) → **NavigationRail** (72px) + адаптивная сетка.
- `expanded`: `>= 1024dp` (Desktop) → **Sidebar** (240px) с переключателем аккаунта/группы вверху + опциональная **Master-Detail** раскладка (2 колонки).

Ключевые виджеты раскладки:
- `OxwaldScaffold` — принимает список `OxwaldNavDestination`, опциональный `contextSwitcher`, `headerActions`, `body`, `detailPane` (для Desktop) и сам переключает BottomNav / Rail / Sidebar.
- `OxwaldAdaptiveModal.show(context, ...)` — на `compact` открывает `showModalBottomSheet` с grabber-хэндлом, на `medium/expanded` — центрированный `Dialog` с ограничением ширины (`maxWidth: 460`) и закрытием по `Esc`.
- `OxwaldDensity` — `InheritedWidget`, автоматически определяющий плотность (`touch` на Android, `desktop` на Linux/Windows/macOS с возможностью ручного переопределения).

---

## 4. Библиотека компонентов (`lib/widgets/` и `lib/ecosystem/`)

### 4.1 Базовые виджеты (`lib/widgets/`)
- **Кнопки (`OxwaldButton`):** варианты `primary`, `tonal`, `neutral`, `ghost`, `danger`; размеры `md` (52px touch / 42px desktop) и `sm` (38px / 34px); поддержка `isLoading`, иконки, hover и focus-ring для клавиатуры.
- **Карточки (`OxwaldCard`):** варианты `filled` (`surface1`), `inset` (прозрачная с рамкой `divider`), `accent` (мягкий градиент с акцентом приложения).
- **Списки (`OxwaldGroupedList` + `OxwaldListTile`):** контейнер со скруглением `18px` и внутренними 1px разделителями, leading-плиткой (`OxwaldIconTile`), trailing-виджетом (шеврон, `OxwaldSwitch`, `OxwaldPill`).
- **Статусы и фильтры:** `OxwaldChip` (переключаемые фильтры периодов/категорий), `OxwaldPill` (статусы с точкой: онлайн/E2E/предупреждение/ошибка), `OxwaldBadge`, `OxwaldProgressBar`.
- **Поля ввода:** `OxwaldTextField` (состояние focus в цвете акцента, очистка, показ пароля, валидация).
- **Состояния:** `OxwaldEmptyState`, `OxwaldErrorBanner`, `OxwaldSkeleton` (shimmer в тонах `surface2`), `OxwaldToast` (всплывающие уведомления внизу на мобильном / справа внизу на десктопе).
- **Графики (лёгкие, на `CustomPainter`, без тяжёлых зависимостей):** `OxwaldStackedBarChart` (для Pulse и статистики), `OxwaldMetricTile`.

### 4.2 Экосистемные виджеты (`lib/ecosystem/`)
- **`OxwaldSsoButton`** — готовая кнопка «Войти через OxwaldPass» (с вариантом 1-клик «Продолжить как Алексей» + аватар).
- **`OxwaldContextSwitcher`** — единый переключатель рабочего контекста: *Личное / Семья «...» / Команды «...»* (используется в Food, Buffer, Torrent, Pulse).
- **`OxwaldAppIcon`** — фирменная иконка приложения на градиентной подложке с опциональным бейджем.
- **`OxwaldUpdateBanner`** — стандартная плашка «Доступна новая версия X.Y.Z · Обновить».
- **`OxwaldOfflineBanner`** — ненавязчивая пилюля «Офлайн-режим (кэш сессии)».
- **`OxwaldDropzoneOverlay`** — полноэкранная подсветка при перетаскивании файла в окно Desktop-приложения.

---

## 5. Storybook-приложение (`storybook/`)

В репозитории `OxwaldDesign` обязательно должно быть полноценное интерактивное **Storybook-приложение** (на базе `widgetbook` или собственного лёгкого каталога историй в `storybook/`), запускаемое на **Desktop (Linux/Windows/macOS)**, **Android** и **Web**.

### Требования к Storybook:
1. **Покрытие 100% публичных виджетов:** каждый компонент из `lib/widgets/`, `lib/layout/` и `lib/ecosystem/` имеет отдельную историю (Story), сгруппированную по категориям (*Theme & Typography*, *Layout*, *Buttons*, *Inputs*, *Cards & Lists*, *Status & Charts*, *Ecosystem*).
2. **Интерактивные параметры (Knobs / Controls):** для каждого виджета прямо в боковой панели можно менять все его свойства в реальном времени:
   - тексты (короткий / длинный с проверкой overflow), наличие иконки/бейджа/trailing;
   - варианты стиля (`primary`, `tonal`, `neutral`, `ghost`, `danger`), состояния (`enabled`, `disabled`, `loading`, `error`, `selected`);
   - размеры (`sm` / `md`) и значения прогресса/счётчиков.
3. **Глобальные переключатели среды (Addons):**
   - **Акцент переднего плана:** быстрый переключатель между всеми пресетами (`OxwaldAccents.id`, `player`, `food`, `buffer`, `torrent`, `abook`, `ibook`, `audio`, `chat`) + произвольный color picker для проверки `OxwaldAccentTheme.fromSeed`.
   - **Плотность ввода:** `OxwaldDensity.touch` ↔ `OxwaldDensity.desktop`.
   - **Предпросмотр устройства / брейкпоинта:** переключение рамки предпросмотра между `compact` (390×844), `medium` (768×1024) и `expanded` (1280×800), а также масштабирование шрифта (`textScaleFactor` 1.0 / 1.3).
4. **Автоматический CI:** Storybook собирается и проверяется в CI (включая возможность публикации статической Web-версии на `oxwald.ru/design` при желании).

---

## 6. Требования к разработке, `AGENTS.md` и проверке

1. **Модульные `AGENTS.md`:** корневой + в `lib/theme/`, `lib/layout/`, `lib/widgets/`, `lib/ecosystem/`. В каждом — таблица виджетов с обязательными параметрами и короткий пример использования.
2. **Golden-тесты:** минимум для `OxwaldButton`, `OxwaldCard`, `OxwaldGroupedList`, `OxwaldScaffold` (mobile + desktop) и `OxwaldContextSwitcher` с 2 разными акцентами (`id` и `player`).
3. **Нулевые внешние тяжёлые зависимости в самой библиотеке:** пакет `oxwald_design` зависит только от `flutter` (и опционально `flutter_svg`), без привязки к Riverpod/Bloc/GoRouter, чтобы каждое приложение могло использовать свой state management (зависимость вроде `widgetbook` живёт строго внутри `storybook/`, а не в основном пакете).

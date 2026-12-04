# Flutter-клиент OxwaldPass

- `lib/core/` содержит REST/gRPC, защищённое хранение сессии, платформенные
  события и самообновление.
- `lib/features/` содержит экраны входа, профиля, устройств, активности,
  настроек владельца, Pulse и Центра обновлений. `lib/shell/` содержит хаб
  и навигацию. Экраны используют компоненты и токены `oxwald_design`.
- `android/`, `windows/` и `linux/` содержат нативные точки входа.
  Android получает SSO, deep links и Share Sheet. Windows обслуживает
  локальный SSO через Named Pipe. Linux использует Unix domain socket.
- Проверяйте изменения с `flutter analyze` и `flutter test`. Для Android
  и Windows дополнительно проверяйте соответствующую сборку. Для Linux
  устанавливайте зависимости Flutter и libsecret из схемы CI.
- Не храните пароли, закрытые ключи, файлы keystore и токены в исходниках.

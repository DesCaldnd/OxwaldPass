# OxwaldPass

Flutter-клиент для Android, Windows, Linux и macOS. По умолчанию использует
`https://oxwald.ru/pass`. Для локальной разработки укажите адрес сервера через
`--dart-define=OXWALD_ISSUER=http://127.0.0.1:8080/pass`.

```sh
flutter pub get
flutter analyze
flutter test
```

Для release-подписи Android задайте `KEYSTORE_PATH`, `KEYSTORE_PASSWORD`,
`KEY_ALIAS` и `KEY_PASSWORD` в окружении. Если все четыре переменные
отсутствуют, сборка выпускает APK без release-подписи. Windows-установщик
собирается из `windows/installer/oxwaldpass.iss` после `flutter build windows`.
Для сборки на macOS установите Xcode и CocoaPods, затем выполните
`flutter build macos --release`. Приложение появится в
`build/macos/Build/Products/Release/OxwaldPass.app` и требует macOS 13.5 или новее.

## Интеграция входа

- Android. Клиент запускает `ru.oxwald.pass.ACTION_SSO_AUTH` в пакете
  `ru.oxwald.pass` через API получения результата Activity. Приложения
  экосистемы должны иметь совпадающую подпись. Перед запуском SDK проверяет
  SHA-256 сертификата OxwaldPass. Зарегистрируйте `oxwald-sso://android`
  как redirect URI клиента.
- Windows. Укажите `\\.\pipe\oxwald-pass-sso` в `WindowsNamedPipeSsoBroker`.
  Сокет доступен SID текущего пользователя.
- Linux. Укажите `$XDG_RUNTIME_DIR/oxwald-pass/sso.sock` в
  `UnixSocketSsoBroker`. Сокет доступен владельцу и проверяет UID клиента.
  Windows и Linux используют зарегистрированный redirect URI
  `oxwald-sso://desktop`.
- Android и Windows принимают внешний OAuth-запрос через
  `oxwald-pass://authorize` с параметрами `response_type=code`,
  `client_id`, зарегистрированным HTTPS `redirect_uri`, `state`,
  `code_challenge` и `code_challenge_method=S256`. Поддерживаются
  необязательные `scope` и `nonce`.
- Браузер и нативные клиенты Android и Windows поддерживают passkey.
  Для Android задайте на сервере `WEBAUTHN_ANDROID_SHA256` со значением SHA-256
  публичного сертификата подписи и опубликуйте `/.well-known/assetlinks.json`
  на домене issuer. Браузерный ключ можно добавить в `/pass/security`.

В OxwaldApi с прежними значениями по умолчанию передавайте актуальные имена
пакета, действия и каналов явно.

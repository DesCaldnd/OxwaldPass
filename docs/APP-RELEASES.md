# Публикация приложений экосистемы

Сервер принимает обновления через `oxwald.id.v1.AppsService/PublishRelease`.
Для публикации нужен действующий токен владельца OxwaldPass, выпущенный именно
для обновляемого приложения. Для OxwaldIBook это `oxwald.ibook`. Токен самой
панели OxwaldPass для публикации OxwaldIBook не подходит. Подготовьте APK до
входа владельца: срок действия access token по умолчанию составляет 15 минут.

## Доверенный источник

Перед запуском сервера укажите `APP_RELEASE_TRUST_JSON`. Настройка хранит
открытые ключи и URL-шаблоны отдельно для каждого приложения и платформы.
Android-выпуск OxwaldIBook использует существующий RSA-4096 ключ подписи APK.

```json
{
  "oxwald.ibook": {
    "ANDROID": {
      "rsa_public_key_der": "<DER SPKI существующего сертификата APK в standard base64>",
      "download_url": "https://github.com/DesCaldnd/OxwaldIBook/releases/download/v{version}/OxwaldIBook-android.apk"
    }
  },
  "oxwald.food": {
    "ANDROID": {
      "ed25519_public_key": "<32 байта ключа релизов Food в standard base64>",
      "download_url": "https://github.com/DesCaldnd/OxwaldFood/releases/download/v{version}/OxwaldFood-android.apk"
    }
  }
}
```

Используйте открытый ключ из `ecosystem/oxwaldibook-android-release-spki.b64`
репозитория OxwaldIBook. Доверенный процесс сборки подписывает 32 сырых байта
SHA-256 APK алгоритмом `SHA256withRSA` и публикует 512 сырых байт подписи
рядом с APK в `OxwaldIBook-android.apk.sig`. Поле `sha256` содержит хеш как
64 hex-символа. В RPC поле `signature_ed25519` для OxwaldIBook пустое.
Сервер сверяет точный HTTPS URL, получает только соседний `.sig` через
разрешённые домены GitHub и проверяет подпись до сохранения выпуска.
`{version}` подставляется без начального `v`.

Другие приложения задают `ed25519_public_key` с 32 байтами открытого ключа
в standard base64 и передают 64 байта подписи Ed25519 в `signature_ed25519`.
Для Food подпись вычисляется непосредственно над 32 сырыми байтами SHA-256 APK;
отдельный `.sig` и RSA не используются. Сервер принимает только канонический
GitHub URL из примера. Android-сборке OxwaldPass дополнительно нужны параметры
`--dart-define=OXWALD_FOOD_RELEASE_ED25519=<standard base64>` и
`--dart-define=OXWALD_FOOD_APK_CERT_SHA256=<64 lowercase hex>`: клиент проверяет
Ed25519-подпись релиза и закреплённый сертификат пакета `ru.oxwald.food`.
Без этих двух значений Food не выдаёт обновление и не запускает установку.
Некорректная конфигурация останавливает запуск сервера. Пустая настройка
оставляет приложения доступными в каталоге и выключает их публикацию через RPC.
Самообновление OxwaldPass через собственный подтверждённый выпуск GitHub
работает отдельно.

## Выбор обновления и уведомления

Версия SemVer и build number возрастают для каждой пары приложения и
платформы. Повтор идентичной публикации возвращает прежнюю запись. Попытка
изменить данные выпущенной версии или понизить SemVer/build отклоняется.
`CheckUpdates` возвращает подписанный выпуск только для зарегистрированного
приложения и платформы, если сервер заново подтвердил сохранённую подпись и
URL, а его build number выше установленного. При этой проверке сервер не
обращается к GitHub. Build number `0` можно передать для ещё
не установленного приложения. При установке APK Android-клиент проверяет
подлинность источника, хеш APK, точное имя пакета и доверенный сертификат.

Публикация сохраняет одну запись «Доступно обновление» в Ленте на аккаунт с
активным сеансом приложения на устройстве нужной платформы. Сеансы и
устройства с отозванным доступом исключаются. Запись появляется одновременно
с выпуском, повторный запрос не создаёт ещё одну запись. Работающие клиенты
получают её через существующий поток Ленты, а клиенты после переподключения
читают сохранённую запись. В уведомлении нет внешней ссылки на APK или
команды установки. Установка выполняется через Центр обновлений.


## Настройка OxwaldBuffer

В каталоге OxwaldPass зарегистрируйте публичное приложение с ID
`oxwald.buffer`, уровнем `ECOSYSTEM` и платформами Android, Windows, Linux и
macOS. Для установленного приложения OxwaldPass зарегистрируйте адреса
`oxwald-sso://android` и `oxwald-sso://desktop`. Включите только области
доступа из манифеста Buffer. Нативный вход требует `openid`, `profile`,
`email`, а привязка устройства — `devices:write`.

В ConfigMap `oxwaldpass-webauthn` задайте ключ
`NATIVE_DEVICE_LOGIN_APPS_JSON`. Пустой объект для приложения разрешает
пароль и TOTP. Для ключей доступа Android укажите точный пакет и SHA-256
сертификата подписанного релиза. Пакеты OxwaldPass и OxwaldBuffer
используют общий сертификат экосистемы. Каждый пакет публикуется отдельной
записью Digital Asset Links. Например:

```json
{
  "oxwald.buffer": {
    "android_package": "ru.oxwald.buffer",
    "android_cert_sha256": "66a3c263bc295c3194204e1917f9c8c25b22580fa791e97932d190f248cee87e"
  }
}
```

Нативный вход использует обычный Device Flow. Для ключа доступа на компьютере
Buffer открывает `/pass/device/passkey?user_code=…`. Страница требует ключ
доступа и переводит пользователя к подтверждению запроса устройства. Клиент
опрашивает исходный device grant, сохраняя значение `device_code` внутри
приложения. На Android окно Credential Manager открывается из Buffer.

При входе по QR OxwaldBuffer добавляет к ссылке `verification_uri_complete`
параметр `proof` со значением SHA-256 в нижнем регистре hex. Входные байты —
UTF-8 `oxwald-native-device-qr-proof-v1`, байт NUL и SHA-256 от
`device_code` в нижнем регистре hex. В QR передаётся только доказательство
для конкретного запроса. OxwaldPass показывает аккаунт, приложение и код
с экрана Buffer. Решение подписывается ключом зарегистрированного
устройства OxwaldPass. OAuth-сеанс Buffer привязывается к устройству Buffer.

После выдачи токена Buffer
регистрирует ключи устройства Ed25519 и X25519 в каталоге и отправляет
`POST /pass/api/v1/auth/device/bind` с этим access token в заголовке
`Authorization: Bearer`. Тело содержит `device_id` в канонической записи UUID
и `signature` в base64url без заполнения. Клиент подписывает Ed25519 байты
UTF-8 `oxwald-device-binding-v1\n<SID>\n<APP_ID>\n<DEVICE_ID>` без последнего
перевода строки. Сервер проверяет активную сессию, зарегистрированное
устройство аккаунта и подпись, затем возвращает HTTP 204. Повтор с тем же
устройством разрешён. Обновите OAuth-токен обычным `grant_type=refresh_token`,
чтобы получить проверяемый claim `did`.

В ConfigMap `oxwaldpass-app-releases` добавьте ключ
`GITHUB_RELEASE_PUBLISHERS_JSON`:

```json
{
  "oxwald.buffer": {
    "repository": "DesCaldnd/OxwaldBuffer",
    "repository_id": "1390430831",
    "owner_id": "77827817",
    "branch": "main",
    "environment": "pass-release",
    "workflow": ".github/workflows/release.yml",
    "runner": "github-hosted",
    "assets": {
      "ANDROID": "OxwaldBuffer-android.apk",
      "WINDOWS": "OxwaldBuffer-windows-x64.exe",
      "LINUX": "OxwaldBuffer-linux-x64.tar.gz",
      "MACOS": "OxwaldBuffer-macos-arm64.zip"
    }
  }
}
```

Добавьте запись `oxwald.buffer` в существующий JSON
`APP_RELEASE_TRUST_JSON`, сохранив записи остальных приложений:

```json
{
  "oxwald.buffer": {
    "ANDROID": {
      "ed25519_public_key": "flvJmcxn6OPwqae0IEuZ09RVJdJ2Srihfa+EahQNO8M=",
      "download_url": "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v{version}/OxwaldBuffer-android.apk"
    },
    "WINDOWS": {
      "ed25519_public_key": "flvJmcxn6OPwqae0IEuZ09RVJdJ2Srihfa+EahQNO8M=",
      "download_url": "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v{version}/OxwaldBuffer-windows-x64.exe"
    },
    "LINUX": {
      "ed25519_public_key": "flvJmcxn6OPwqae0IEuZ09RVJdJ2Srihfa+EahQNO8M=",
      "download_url": "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v{version}/OxwaldBuffer-linux-x64.tar.gz"
    },
    "MACOS": {
      "ed25519_public_key": "flvJmcxn6OPwqae0IEuZ09RVJdJ2Srihfa+EahQNO8M=",
      "download_url": "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v{version}/OxwaldBuffer-macos-arm64.zip"
    }
  }
}
```

Задание `Release` получает GitHub Actions OIDC JWT с аудиторией
`https://oxwald.ru/pass/releases/oxwald.buffer`. Проверка доступа выполняется
запросом `POST /pass/releases/oxwald.buffer/verify` с JSON-полем `sourceSha`.
Публикация отправляет тот же `sourceSha` в
`POST /pass/releases/oxwald.buffer` вместе с полями `version`, `buildNumber`,
`platform`, `downloadUrl`, `sha256`, `signatureEd25519` и `changelog`.
Подпись передаётся в standard base64, SHA-256 в нижнем регистре hex. GitHub
должен вернуть digest опубликованного файла и SHA коммита, на который
указывает соответствующий тег. Проверка повторного запроса связывает
идентификатор утверждения с конкретной платформой и телом запроса.

Центр обновлений проверяет подпись Ed25519 и SHA-256 каждого пакета. В Android
и Windows он открывает системный установщик. В Linux открывается архив, в
macOS Finder выделяет проверенный архив для распаковки.
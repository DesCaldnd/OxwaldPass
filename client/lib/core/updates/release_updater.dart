import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:pub_semver/pub_semver.dart';

enum UpdatePlatform { android, windows, macos, unsupported }

typedef UpdateRequest = Future<UpdateResponse> Function(Uri url);
typedef UpdateProgress = void Function(double fraction);

class UpdateResponse {
  const UpdateResponse(this.statusCode, this.body);

  final int statusCode;
  final Stream<List<int>> body;
}

class UpdateException implements Exception {
  const UpdateException(this.message);

  final String message;

  @override
  String toString() => message;
}

class AvailableUpdate {
  const AvailableUpdate._(
    this.version,
    this.releasePage,
    this.notes,
    this._platform,
    this._installer,
    this._checksums,
  );

  final String version;
  final Uri releasePage;
  final String notes;
  final UpdatePlatform _platform;
  final _ReleaseAsset _installer;
  final _ReleaseAsset _checksums;

  String get assetName => _installer.name;
  int get downloadBytes => _installer.size;
  bool get isDiskImage => _platform == UpdatePlatform.macos;
}

class ReleaseUpdater {
  ReleaseUpdater({
    required UpdatePlatform platform,
    required UpdateRequest request,
    required Future<Directory> Function() temporaryDirectory,
    required Future<void> Function(File file) launchInstaller,
    void Function()? close,
  }) : _platform = platform,
       _request = request,
       _temporaryDirectory = temporaryDirectory,
       _launchInstaller = launchInstaller,
       _close = close;

  factory ReleaseUpdater.production() {
    final platform = switch (Platform.operatingSystem) {
      'android' => UpdatePlatform.android,
      'windows' => UpdatePlatform.windows,
      'macos' => UpdatePlatform.macos,
      _ => UpdatePlatform.unsupported,
    };
    final client = HttpClient()..connectionTimeout = _timeout;
    return ReleaseUpdater(
      platform: platform,
      request: (url) => _githubRequest(client, url),
      temporaryDirectory: getTemporaryDirectory,
      launchInstaller: (file) => _install(platform, file),
      close: () => client.close(force: true),
    );
  }

  static const _repository = 'DesCaldnd/OxwaldPass';
  static final _latest = Uri.https(
    'api.github.com',
    '/repos/$_repository/releases/latest',
  );
  static const _timeout = Duration(seconds: 30);
  static const _maxMetadataBytes = 1024 * 1024;
  static final _assetName = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$');
  static final _windowsDeviceName = RegExp(
    r'^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)',
    caseSensitive: false,
  );

  final UpdatePlatform _platform;
  final UpdateRequest _request;
  final Future<Directory> Function() _temporaryDirectory;
  final Future<void> Function(File) _launchInstaller;
  final void Function()? _close;
  bool _installing = false;

  bool get isSupported => _platform != UpdatePlatform.unsupported;

  void close() => _close?.call();

  Future<AvailableUpdate?> checkForUpdate(String currentVersion) async {
    if (!isSupported) return null;

    final current = _parseVersion(currentVersion);
    final response = await _request(_latest);
    if (response.statusCode == HttpStatus.notFound) {
      await response.body.listen(null).cancel();
      return null;
    }

    final json = jsonDecode(await _readText(response));
    if (json is! Map<String, dynamic> || json['tag_name'] is! String) {
      throw const UpdateException('Некорректные данные релиза GitHub.');
    }

    final tag = json['tag_name'] as String;
    final version = _parseVersion(tag);
    if (json['draft'] == true ||
        json['prerelease'] == true ||
        version.isPreRelease ||
        version <= current) {
      return null;
    }

    final assets = json['assets'];
    if (assets is! List) {
      throw const UpdateException('В релизе отсутствуют файлы обновления.');
    }

    final installer = _findAsset(
      assets,
      tag,
      (name) => switch (_platform) {
        UpdatePlatform.android => name.toLowerCase().endsWith('.apk'),
        UpdatePlatform.windows => name.toLowerCase().endsWith('.exe'),
        UpdatePlatform.macos => name == 'OxwaldPass-macos.dmg',
        UpdatePlatform.unsupported => false,
      },
    );
    final checksums = _findAsset(assets, tag, (name) => name == 'SHA256SUMS');
    final notes = json['body'];
    return AvailableUpdate._(
      tag.startsWith('v') ? tag.substring(1) : tag,
      Uri(
        scheme: 'https',
        host: 'github.com',
        pathSegments: ['DesCaldnd', 'OxwaldPass', 'releases', 'tag', tag],
      ),
      notes is String ? notes : '',
      _platform,
      installer,
      checksums,
    );
  }

  Future<void> downloadAndInstall(
    AvailableUpdate update, {
    UpdateProgress? onProgress,
  }) async {
    if (!isSupported || update._platform != _platform) {
      throw const UpdateException('Обновление на этой платформе недоступно.');
    }
    if (_installing) {
      throw const UpdateException('Обновление уже загружается.');
    }

    _installing = true;
    Directory? staging;
    File? cachedInstaller;
    var handedOff = false;
    var awaitingPermission = false;
    try {
      final manifest = await _readText(await _request(update._checksums.url));
      final expectedHash = _findChecksum(manifest, update.assetName);
      final temporaryDirectory = await _temporaryDirectory();
      final storage = Directory.fromUri(
        temporaryDirectory.uri.resolve('updates/'),
      );
      await storage.create(recursive: true);
      final pending = _platform == UpdatePlatform.android || update.isDiskImage
          ? File.fromUri(
              storage.uri.resolve(
                'verified-$expectedHash-${update.assetName}/${update.assetName}',
              ),
            )
          : null;
      if (pending != null && await pending.exists()) {
        if (await pending.length() == update.downloadBytes) {
          onProgress?.call(1);
          if (await _hasChecksum(pending, expectedHash)) {
            cachedInstaller = pending;
          }
        }
        if (cachedInstaller == null) {
          await pending.delete();
          await pending.parent.delete();
        }
      }

      var file = cachedInstaller;
      if (file == null) {
        staging = await storage.createTemp('release-');
        file = File.fromUri(staging.uri.resolve(update.assetName));
        await _download(update, file, onProgress);
        if (!await _hasChecksum(file, expectedHash)) {
          throw const UpdateException(
            'Не совпадает контрольная сумма SHA-256.',
          );
        }
        if (pending != null) {
          // Reuse the verified file after Android settings or when reopening the DMG.
          await pending.parent.create();
          file = cachedInstaller = await file.rename(pending.path);
        }
      }

      // The installer still needs this file after the platform launch returns.
      try {
        await _launchInstaller(file);
        handedOff = true;
      } on PlatformException catch (error) {
        awaitingPermission =
            cachedInstaller != null &&
            error.code == 'install_permission_required';
        rethrow;
      }
    } finally {
      try {
        if (staging != null && (!handedOff || cachedInstaller != null)) {
          await staging.delete(recursive: true);
        }
        if (!handedOff && !awaitingPermission && cachedInstaller != null) {
          await cachedInstaller.delete();
          await cachedInstaller.parent.delete();
        }
      } on FileSystemException {
        // A cleanup error must not replace the verification or launch error.
      } finally {
        _installing = false;
      }
    }
  }

  Future<void> _download(
    AvailableUpdate update,
    File file,
    UpdateProgress? onProgress,
  ) async {
    final response = await _request(update._installer.url);
    await _requireOk(response);
    final writer = await file.open(mode: FileMode.writeOnly);
    try {
      var written = 0;
      onProgress?.call(0);
      await for (final chunk in response.body) {
        written += chunk.length;
        if (written > update.downloadBytes) {
          throw const UpdateException(
            'Размер файла отличается от указанного в релизе.',
          );
        }
        await writer.writeFrom(chunk);
        onProgress?.call(written / update.downloadBytes);
      }
      if (written != update.downloadBytes) {
        throw const UpdateException('Файл обновления загружен не полностью.');
      }
      await writer.flush();
    } finally {
      await writer.close();
    }
  }

  static Future<bool> _hasChecksum(File file, String expectedHash) async =>
      (await sha256.bind(file.openRead()).first).toString() == expectedHash;

  static Version _parseVersion(String value) {
    final tag = value.startsWith('v') ? value.substring(1) : value;
    try {
      final version = Version.parse(tag);
      return Version(
        version.major,
        version.minor,
        version.patch,
        pre: version.isPreRelease ? version.preRelease.join('.') : null,
      );
    } on FormatException {
      throw const UpdateException('Некорректная версия приложения.');
    }
  }

  static _ReleaseAsset _findAsset(
    List<dynamic> assets,
    String tag,
    bool Function(String name) matches,
  ) {
    final candidates = assets.whereType<Map<String, dynamic>>().where(
      (asset) => asset['name'] is String && matches(asset['name'] as String),
    );
    if (candidates.length != 1) {
      throw const UpdateException(
        'В релизе отсутствует однозначный файл обновления.',
      );
    }

    final asset = candidates.single;
    final name = asset['name'] as String;
    final size = asset['size'];
    final url = Uri(
      scheme: 'https',
      host: 'github.com',
      pathSegments: [
        'DesCaldnd',
        'OxwaldPass',
        'releases',
        'download',
        tag,
        name,
      ],
    );
    if (_assetName.stringMatch(name) != name ||
        _windowsDeviceName.hasMatch(name) ||
        asset['state'] != 'uploaded' ||
        size is! int ||
        size <= 0 ||
        Uri.tryParse(asset['browser_download_url']?.toString() ?? '') != url) {
      throw const UpdateException('Некорректный файл релиза GitHub.');
    }
    return _ReleaseAsset(name, size, url);
  }

  static String _findChecksum(String manifest, String assetName) {
    final checksumLine = RegExp(r'^([0-9a-fA-F]{64}) [ *](.+)$');
    final hashes = const LineSplitter()
        .convert(manifest)
        .map(checksumLine.firstMatch)
        .whereType<RegExpMatch>()
        .where((match) => match[2] == assetName);
    if (hashes.length != 1) {
      throw const UpdateException(
        'В SHA256SUMS нет однозначной суммы для файла.',
      );
    }
    return hashes.single[1]!.toLowerCase();
  }

  static Future<String> _readText(UpdateResponse response) async {
    await _requireOk(response);
    final buffer = BytesBuilder(copy: false);
    await for (final chunk in response.body) {
      if (buffer.length + chunk.length > _maxMetadataBytes) {
        throw const UpdateException(
          'Данные релиза превышают допустимый размер.',
        );
      }
      buffer.add(chunk);
    }
    return utf8.decode(buffer.takeBytes());
  }

  static Future<void> _requireOk(UpdateResponse response) async {
    if (response.statusCode != HttpStatus.ok) {
      await response.body.listen(null).cancel();
      throw UpdateException(
        'Не удалось получить релиз GitHub (HTTP ${response.statusCode}).',
      );
    }
  }

  static Future<UpdateResponse> _githubRequest(
    HttpClient client,
    Uri url,
  ) async {
    const hosts = {
      'api.github.com',
      'github.com',
      'objects.githubusercontent.com',
      'release-assets.githubusercontent.com',
    };
    for (var redirects = 0; redirects <= 5; redirects++) {
      if (url.scheme != 'https' ||
          !hosts.contains(url.host) ||
          url.port != 443 ||
          url.userInfo.isNotEmpty) {
        throw const UpdateException('Недопустимый адрес загрузки обновления.');
      }
      final request = await client.getUrl(url).timeout(_timeout);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.userAgentHeader, 'OxwaldPass');
      final response = await request.close().timeout(_timeout);
      if (!response.isRedirect) {
        return UpdateResponse(response.statusCode, response.timeout(_timeout));
      }
      final location = response.headers.value(HttpHeaders.locationHeader);
      await response.listen(null).cancel();
      if (location == null) {
        throw const UpdateException(
          'GitHub не указал адрес загрузки обновления.',
        );
      }
      url = url.resolve(location);
    }
    throw const UpdateException('Слишком много перенаправлений при загрузке.');
  }

  static Future<void> _install(UpdatePlatform platform, File file) async {
    switch (platform) {
      case UpdatePlatform.android:
        const channel = MethodChannel('ru.oxwald.pass/updates');
        await channel.invokeMethod<void>('installApk', {'path': file.path});
      case UpdatePlatform.windows:
        await Process.start(
          file.path,
          const [],
          workingDirectory: file.parent.path,
          mode: ProcessStartMode.detached,
        );
      case UpdatePlatform.macos:
        const channel = MethodChannel('ru.oxwald.pass/updates');
        final opened = await channel.invokeMethod<bool>('openDiskImage', {
          'path': file.path,
        });
        if (opened != true) {
          throw const UpdateException(
            'Не удалось открыть DMG. Скачайте его со страницы релиза на GitHub.',
          );
        }
      case UpdatePlatform.unsupported:
        throw const UpdateException('Обновление на этой платформе недоступно.');
    }
  }
}

class _ReleaseAsset {
  const _ReleaseAsset(this.name, this.size, this.url);

  final String name;
  final int size;
  final Uri url;
}

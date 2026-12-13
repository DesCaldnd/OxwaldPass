import 'dart:convert';
import 'dart:ffi' show Abi;
import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart' as cryptography;
import 'package:fixnum/fixnum.dart';
import 'package:flutter/services.dart';
import 'package:grpc/grpc.dart';
import 'package:oxwald_proto/oxwald_proto.dart';
import 'package:path_provider/path_provider.dart';

import '../pass_api.dart';
import 'release_updater.dart';

const ibookAppId = 'oxwald.ibook';
const bufferAppId = 'oxwald.buffer';
const foodAppId = 'oxwald.food';
const playerAppId = 'oxwald.player';
const playerAndroidPackage = 'com.oxwald.player';
// Public verification key paired with the protected Player release signer.
const _playerReleaseKey = 'rjZzltbVaOKzDli/y1r4rJvvlJwqKBnqu9Xch7quc28=';
// Public verification key paired with the protected Buffer release signer.
const _bufferReleaseKey = 'flvJmcxn6OPwqae0IEuZ09RVJdJ2Srihfa+EahQNO8M=';
const _ibookAsset = 'OxwaldIBook-android.apk';
const _android = DevicePlatform.DEVICE_PLATFORM_ANDROID;
const _updates = MethodChannel('ru.oxwald.pass/updates');
const _maxBytes = 256 * 1024 * 1024;
final _version = RegExp(r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$');
final _sha256 = RegExp(r'^[0-9a-f]{64}$');

Future<bool> verifyEd25519Release(
  String encodedKey,
  Uint8List digest,
  Uint8List signature,
) async {
  try {
    final key = base64.decode(encodedKey);
    if (key.length != 32 || signature.length != 64) return false;
    return await cryptography.Ed25519().verify(
      digest,
      signature: cryptography.Signature(
        signature,
        publicKey: cryptography.SimplePublicKey(
          key,
          type: cryptography.KeyPairType.ed25519,
        ),
      ),
    );
  } on FormatException {
    return false;
  }
}

final class CompanionUpdate {
  const CompanionUpdate._(
    this._owner,
    this._release,
    this._session,
    this.installed,
  );

  final CompanionUpdater _owner;

  final AppRelease _release;
  final String _session;
  final bool installed;

  String get version => _release.version;
  String get notes => _release.changelog;
}

final class CompanionUpdater {
  CompanionUpdater({
    required Future<bool> Function(Uint8List, Uint8List) verifySignature,
    required String? Function() sessionId,
    required Future<int> Function() installedBuild,
    required Future<CheckUpdatesResponse> Function(CheckUpdatesRequest) check,
    required UpdateRequest download,
    required Future<Directory> Function() temporaryDirectory,
    required Future<void> Function(File, int, String) launchInstaller,
    void Function()? close,
    String appId = ibookAppId,
    this.name = 'OxwaldIBook',
    String asset = _ibookAsset,
    String repository = 'DesCaldnd/OxwaldIBook',
    DevicePlatform platform = _android,
    bool detachedRsa = true,
    this.opensArchive = false,
  }) : _appId = appId,
       _asset = asset,
       _repository = repository,
       _platform = platform,
       _detachedRsa = detachedRsa,
       _verifySignature = verifySignature,
       _sessionId = sessionId,
       _installedBuild = installedBuild,
       _check = check,
       _download = download,
       _temporaryDirectory = temporaryDirectory,
       _launchInstaller = launchInstaller,
       _close = close;

  static CompanionUpdater? production(
    PassApi api, {
    String appId = ibookAppId,
    String name = 'OxwaldIBook',
    String asset = _ibookAsset,
    String repository = 'DesCaldnd/OxwaldIBook',
    bool detachedRsa = true,
    String ed25519PublicKey = '',
    String certificateSha256 = '',
  }) {
    if (!Platform.isAndroid) return null;

    final apps = AppsServiceClient(api.grpcChannel);
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 30);
    return CompanionUpdater(
      appId: appId,
      name: name,
      asset: asset,
      repository: repository,
      detachedRsa: detachedRsa,
      verifySignature: (digest, signature) async {
        if (!detachedRsa) {
          return verifyEd25519Release(ed25519PublicKey, digest, signature);
        }
        return (await _updates.invokeMethod<bool>('verifyCompanionRelease', {
              'appId': appId,
              'digest': digest,
              'signature': signature,
            })) ==
            true;
      },
      sessionId: () => api.session.value?.sessionId,
      installedBuild: () async =>
          (await _updates.invokeMethod<int>('companionBuildNumber', {
            'appId': appId,
            'certificate': certificateSha256,
          })) ??
          0,
      check: (request) => apps.checkUpdates(
        request,
        options: api.grpcOptions.mergedWith(
          CallOptions(timeout: const Duration(seconds: 15)),
        ),
      ),
      download: (url) => ReleaseUpdater.githubRequest(client, url),
      temporaryDirectory: getTemporaryDirectory,
      launchInstaller: (apk, build, version) =>
          _updates.invokeMethod<void>('installCompanionApk', {
            'appId': appId,
            'certificate': certificateSha256,
            'path': apk.path,
            'build': build,
            'version': version,
          }),
      close: () => client.close(force: true),
    );
  }

  static CompanionUpdater? playerProduction(PassApi api) => production(
    api,
    appId: playerAppId,
    name: 'OxwaldPlayer',
    asset: 'OxwaldPlayer-android.apk',
    repository: 'DesCaldnd/OxwaldPlayer',
    detachedRsa: false,
    ed25519PublicKey: _playerReleaseKey,
  );

  static CompanionUpdater? bufferProduction(PassApi api) {
    final (DevicePlatform platform, String asset) = switch (Abi.current()) {
      Abi.androidArm ||
      Abi.androidArm64 ||
      Abi.androidX64 => (_android, 'OxwaldBuffer-android.apk'),
      Abi.windowsX64 => (
        DevicePlatform.DEVICE_PLATFORM_WINDOWS,
        'OxwaldBuffer-windows-x64.exe',
      ),
      Abi.linuxX64 => (
        DevicePlatform.DEVICE_PLATFORM_LINUX,
        'OxwaldBuffer-linux-x64.tar.gz',
      ),
      Abi.macosArm64 => (
        DevicePlatform.DEVICE_PLATFORM_MACOS,
        'OxwaldBuffer-macos-arm64.dmg',
      ),
      _ => (DevicePlatform.DEVICE_PLATFORM_UNSPECIFIED, ''),
    };
    if (asset.isEmpty) return null;
    final publicKey = cryptography.SimplePublicKey(
      base64Decode(_bufferReleaseKey),
      type: cryptography.KeyPairType.ed25519,
    );
    final apps = AppsServiceClient(api.grpcChannel);
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 30);
    return CompanionUpdater(
      appId: bufferAppId,
      name: 'OxwaldBuffer',
      asset: asset,
      repository: 'DesCaldnd/OxwaldBuffer',
      platform: platform,
      detachedRsa: false,
      opensArchive: Platform.isLinux,
      verifySignature: (digest, signature) => cryptography.Ed25519().verify(
        digest,
        signature: cryptography.Signature(signature, publicKey: publicKey),
      ),
      sessionId: () => api.session.value?.sessionId,
      installedBuild: _installedBufferBuild,
      check: (request) => apps.checkUpdates(
        request,
        options: api.grpcOptions.mergedWith(
          CallOptions(timeout: const Duration(seconds: 15)),
        ),
      ),
      download: (url) => ReleaseUpdater.githubRequest(client, url),
      temporaryDirectory: getTemporaryDirectory,
      launchInstaller: _openBufferInstaller,
      close: () => client.close(force: true),
    );
  }

  static Future<int> _installedBufferBuild() async {
    if (Platform.isAndroid || Platform.isMacOS) {
      return (await _updates.invokeMethod<int>('bufferBuildNumber')) ?? 0;
    }
    if (Platform.isWindows) {
      for (final hive in ['HKCU', 'HKLM']) {
        final result = await Process.run('reg.exe', [
          'query',
          '$hive\\Software\\Oxwald\\OxwaldBuffer',
          '/v',
          'BuildNumber',
        ]);
        if (result.exitCode != 0) continue;
        final version = RegExp(
          r'\bREG_DWORD\s+0x([0-9a-fA-F]+)',
        ).firstMatch(result.stdout as String);
        final installed = int.tryParse(version?.group(1) ?? '', radix: 16);
        if (installed != null) return installed;
      }
      return 0;
    }
    final home = Platform.environment['HOME'];
    final data =
        Platform.environment['XDG_DATA_HOME'] ??
        (home == null ? null : '$home/.local/share');
    if (data == null || !data.startsWith('/')) return 0;
    final marker = File('$data/oxwald-buffer/install-dir');
    try {
      if (!await marker.exists() || await marker.length() > 4096) return 0;
      final path = (await marker.readAsString()).trim();
      if (!path.startsWith('/') ||
          path.contains('\n') ||
          !await File('$path/OxwaldBuffer').exists()) {
        return 0;
      }
      final build = File('$path/build-number');
      if (!await build.exists() || await build.length() > 32) return 0;
      return int.tryParse((await build.readAsString()).trim()) ?? 0;
    } on FileSystemException {
      return 0;
    }
  }

  static Future<void> _openBufferInstaller(
    File asset,
    int build,
    String version,
  ) async {
    if (Platform.isAndroid) {
      await _updates.invokeMethod<void>('installBufferApk', {
        'path': asset.path,
        'build': build,
        'version': version,
      });
    } else if (Platform.isMacOS) {
      final opened = await _updates.invokeMethod<bool>('openBufferDiskImage', {
        'path': asset.path,
      });
      if (opened != true) {
        throw const UpdateException('Не удалось открыть DMG OxwaldBuffer.');
      }
    } else if (Platform.isWindows) {
      await Process.start(
        asset.path,
        const [],
        mode: ProcessStartMode.detached,
      );
    } else {
      final result = await Process.run('xdg-open', [asset.path]);
      if (result.exitCode != 0) {
        throw UpdateException(
          'Не удалось открыть архив OxwaldBuffer. Файл сохранён по адресу ${asset.path}',
        );
      }
    }
  }

  final String _appId;
  final String name;
  final String _asset;
  final String _repository;
  final DevicePlatform _platform;
  final bool _detachedRsa;
  final bool opensArchive;
  bool get opensDiskImage => _platform == DevicePlatform.DEVICE_PLATFORM_MACOS;
  final Future<bool> Function(Uint8List, Uint8List) _verifySignature;
  final String? Function() _sessionId;
  final Future<int> Function() _installedBuild;
  final Future<CheckUpdatesResponse> Function(CheckUpdatesRequest) _check;
  final UpdateRequest _download;
  final Future<Directory> Function() _temporaryDirectory;
  final Future<void> Function(File, int, String) _launchInstaller;
  final void Function()? _close;
  bool _installing = false;

  void close() => _close?.call();

  Future<CompanionUpdate?> checkForUpdate() async {
    final session = _sessionId();
    if (session == null) return null;
    final currentBuild = await _installedBuild();
    _requireSession(session);
    final response = await _check(
      CheckUpdatesRequest(
        installed: [
          InstalledAppVersion(
            appId: _appId,
            platform: _platform,
            currentBuildNumber: Int64(currentBuild),
          ),
        ],
      ),
    );
    _requireSession(session);
    final candidates = response.availableUpdates.where(
      (release) =>
          release.appId == _appId &&
          release.platform == _platform &&
          release.buildNumber > Int64(currentBuild),
    );
    if (candidates.isEmpty) return null;
    final candidate = candidates.length == 1
        ? (AppRelease.fromBuffer(candidates.single.writeToBuffer())..freeze())
        : null;
    if (candidate == null || !await _trusted(candidate)) {
      throw UpdateException('Не удалось проверить подпись релиза $name.');
    }
    _requireSession(session);
    return CompanionUpdate._(this, candidate, session, currentBuild > 0);
  }

  Future<bool> _trusted(AppRelease release) async {
    if (release.appId != _appId ||
        release.platform != _platform ||
        release.buildNumber <= Int64.ZERO ||
        release.buildNumber > Int64(2100000000) ||
        !_version.hasMatch(release.version) ||
        !_sha256.hasMatch(release.sha256) ||
        release.downloadUrl !=
            'https://github.com/$_repository/releases/download/v${release.version}/$_asset') {
      return false;
    }
    final digest = Uint8List.fromList(
      List.generate(
        32,
        (index) => int.parse(
          release.sha256.substring(index * 2, index * 2 + 2),
          radix: 16,
        ),
      ),
    );
    if (!_detachedRsa) {
      return release.signatureEd25519.length == 64 &&
          await _verifySignature(
            digest,
            Uint8List.fromList(release.signatureEd25519),
          );
    }
    if (release.signatureEd25519.isNotEmpty) return false;
    final response = await _download(Uri.parse('${release.downloadUrl}.sig'));
    if (response.statusCode != HttpStatus.ok) {
      await response.body.listen(null).cancel();
      return false;
    }
    final signature = BytesBuilder(copy: false);
    await for (final chunk in response.body) {
      if (signature.length + chunk.length > 512) return false;
      signature.add(chunk);
    }
    if (signature.length != 512) return false;
    return _verifySignature(digest, signature.takeBytes());
  }

  Future<void> install(CompanionUpdate update) async {
    if (!identical(update._owner, this)) {
      throw UpdateException('Релиз не относится к $name.');
    }
    if (_installing) {
      throw UpdateException('Обновление $name уже загружается.');
    }
    _requireSession(update._session);
    _installing = true;
    final release = update._release;
    Directory? staging;
    try {
      if (release.buildNumber <= Int64(await _installedBuild())) {
        throw UpdateException('Эта версия $name уже установлена.');
      }
      _requireSession(update._session);
      final cache = await _temporaryDirectory();
      final storage = Directory.fromUri(
        cache.uri.resolve('updates/${_appId.split('.').last}/'),
      );
      await storage.create(recursive: true);
      final verified = File.fromUri(storage.uri.resolve(_asset));
      if (!await _matches(verified, release.sha256)) {
        staging = await storage.createTemp('download-');
        final partial = File.fromUri(staging.uri.resolve(_asset));
        await _save(await _download(Uri.parse(release.downloadUrl)), partial);
        if (!await _matches(partial, release.sha256)) {
          throw UpdateException('Не совпадает контрольная сумма файла $name.');
        }
        _requireSession(update._session);
        await partial.rename(verified.path);
      }
      _requireSession(update._session);
      await _launchInstaller(
        verified,
        release.buildNumber.toInt(),
        release.version,
      );
    } finally {
      try {
        await staging?.delete(recursive: true);
      } on FileSystemException {
        // A cleanup error must not hide a verification or installation error.
      } finally {
        _installing = false;
      }
    }
  }

  void _requireSession(String expected) {
    if (_sessionId() != expected) {
      throw const UpdateException('Сеанс OxwaldPass завершён.');
    }
  }

  static Future<bool> _matches(File file, String hash) async =>
      await file.exists() &&
      await file.length() <= _maxBytes &&
      (await sha256.bind(file.openRead()).first).toString() == hash;

  Future<void> _save(UpdateResponse response, File file) async {
    if (response.statusCode != HttpStatus.ok) {
      await response.body.listen(null).cancel();
      throw UpdateException('Не удалось загрузить $name.');
    }
    final output = await file.open(mode: FileMode.writeOnly);
    var size = 0;
    try {
      await for (final chunk in response.body) {
        size += chunk.length;
        if (size > _maxBytes) {
          throw UpdateException('Файл $name превышает допустимый размер.');
        }
        await output.writeFrom(chunk);
      }
    } finally {
      await output.close();
    }
  }
}

import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

import 'package:crypto/crypto.dart';
import 'package:fixnum/fixnum.dart';
import 'package:flutter/services.dart';
import 'package:grpc/grpc.dart';
import 'package:oxwald_proto/oxwald_proto.dart';
import 'package:path_provider/path_provider.dart';

import '../pass_api.dart';
import 'release_updater.dart';

const ibookAppId = 'oxwald.ibook';
const _ibookAsset = 'OxwaldIBook-android.apk';
const _android = DevicePlatform.DEVICE_PLATFORM_ANDROID;
const _updates = MethodChannel('ru.oxwald.pass/updates');
const _maxBytes = 256 * 1024 * 1024;
final _version = RegExp(r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$');
final _sha256 = RegExp(r'^[0-9a-f]{64}$');

final class CompanionUpdate {
  const CompanionUpdate._(this._release, this._session, this.installed);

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
  }) : _verifySignature = verifySignature,
       _sessionId = sessionId,
       _installedBuild = installedBuild,
       _check = check,
       _download = download,
       _temporaryDirectory = temporaryDirectory,
       _launchInstaller = launchInstaller,
       _close = close;

  static CompanionUpdater? production(PassApi api) {
    if (!Platform.isAndroid) return null;

    final apps = AppsServiceClient(api.grpcChannel);
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 30);
    return CompanionUpdater(
      verifySignature: (digest, signature) async =>
          (await _updates.invokeMethod<bool>('verifyCompanionRelease', {
            'digest': digest,
            'signature': signature,
          })) ==
          true,
      sessionId: () => api.session.value?.sessionId,
      installedBuild: () async =>
          (await _updates.invokeMethod<int>('companionBuildNumber')) ?? 0,
      check: (request) => apps.checkUpdates(
        request,
        options: api.grpcOptions.mergedWith(
          CallOptions(timeout: const Duration(seconds: 15)),
        ),
      ),
      download: (url) => ReleaseUpdater.githubRequest(client, url),
      temporaryDirectory: getTemporaryDirectory,
      launchInstaller: (apk, build, version) => _updates.invokeMethod<void>(
        'installCompanionApk',
        {'path': apk.path, 'build': build, 'version': version},
      ),
      close: () => client.close(force: true),
    );
  }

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
            appId: ibookAppId,
            platform: _android,
            currentBuildNumber: Int64(currentBuild),
          ),
        ],
      ),
    );
    _requireSession(session);
    final candidates = response.availableUpdates.where(
      (release) =>
          release.appId == ibookAppId &&
          release.platform == _android &&
          release.buildNumber > Int64(currentBuild),
    );
    if (candidates.isEmpty) return null;
    final candidate = candidates.length == 1
        ? (AppRelease.fromBuffer(candidates.single.writeToBuffer())..freeze())
        : null;
    if (candidate == null || !await _trusted(candidate)) {
      throw const UpdateException(
        'Не удалось проверить подпись релиза OxwaldIBook.',
      );
    }
    _requireSession(session);
    return CompanionUpdate._(candidate, session, currentBuild > 0);
  }

  Future<bool> _trusted(AppRelease release) async {
    if (release.appId != ibookAppId ||
        release.platform != _android ||
        release.buildNumber <= Int64.ZERO ||
        release.buildNumber > Int64(2100000000) ||
        !_version.hasMatch(release.version) ||
        !_sha256.hasMatch(release.sha256) ||
        release.signatureEd25519.isNotEmpty ||
        release.downloadUrl !=
            'https://github.com/DesCaldnd/OxwaldIBook/releases/download/v${release.version}/$_ibookAsset') {
      return false;
    }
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
    final digest = Uint8List.fromList(
      List.generate(
        32,
        (index) => int.parse(
          release.sha256.substring(index * 2, index * 2 + 2),
          radix: 16,
        ),
      ),
    );
    return _verifySignature(digest, signature.takeBytes());
  }

  Future<void> install(CompanionUpdate update) async {
    if (_installing) {
      throw const UpdateException('Обновление OxwaldIBook уже загружается.');
    }
    _requireSession(update._session);
    _installing = true;
    final release = update._release;
    Directory? staging;
    try {
      if (release.buildNumber <= Int64(await _installedBuild())) {
        throw const UpdateException('Эта версия OxwaldIBook уже установлена.');
      }
      _requireSession(update._session);
      final cache = await _temporaryDirectory();
      final storage = Directory.fromUri(cache.uri.resolve('updates/ibook/'));
      await storage.create(recursive: true);
      final verified = File.fromUri(storage.uri.resolve(_ibookAsset));
      if (!await _matches(verified, release.sha256)) {
        staging = await storage.createTemp('download-');
        final partial = File.fromUri(staging.uri.resolve(_ibookAsset));
        await _save(await _download(Uri.parse(release.downloadUrl)), partial);
        if (!await _matches(partial, release.sha256)) {
          throw const UpdateException(
            'Не совпадает контрольная сумма APK OxwaldIBook.',
          );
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

  static Future<void> _save(UpdateResponse response, File file) async {
    if (response.statusCode != HttpStatus.ok) {
      await response.body.listen(null).cancel();
      throw const UpdateException('Не удалось загрузить APK OxwaldIBook.');
    }
    final output = await file.open(mode: FileMode.writeOnly);
    var size = 0;
    try {
      await for (final chunk in response.body) {
        size += chunk.length;
        if (size > _maxBytes) {
          throw const UpdateException(
            'APK OxwaldIBook превышает допустимый размер.',
          );
        }
        await output.writeFrom(chunk);
      }
    } finally {
      await output.close();
    }
  }
}

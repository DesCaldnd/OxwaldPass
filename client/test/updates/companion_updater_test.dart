import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:fixnum/fixnum.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_pass/core/updates/companion_updater.dart';
import 'package:oxwald_pass/core/updates/release_updater.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

void main() {
  late Directory cache;
  late AppRelease release;
  late List<int> payload;
  late List<int> expectedDigest;
  late List<int> detached;
  late String session;
  late int installedBuild;
  late int checks;
  late int downloads;
  late int launches;
  late bool permission;
  late bool authenticSignature;

  setUp(() async {
    cache = await Directory.systemTemp.createTemp('pass-companion-test-');
    addTearDown(() => cache.delete(recursive: true));
    payload = [0x50, 0x4b, 0x20, 0x26];
    final digest = sha256.convert(payload);
    expectedDigest = digest.bytes;
    detached = List.filled(512, 88);
    release = AppRelease(
      appId: ibookAppId,
      platform: DevicePlatform.DEVICE_PLATFORM_ANDROID,
      version: '1.2.1',
      buildNumber: Int64(4),
      downloadUrl:
          'https://github.com/DesCaldnd/OxwaldIBook/releases/download/v1.2.1/OxwaldIBook-android.apk',
      sha256: digest.toString(),
    );
    session = 'qa-session';
    installedBuild = 3;
    checks = downloads = launches = 0;
    permission = true;
    authenticSignature = true;
  });

  CompanionUpdater updater({
    String appId = ibookAppId,
    String name = 'OxwaldIBook',
  }) => CompanionUpdater(
    appId: appId,
    name: name,
    asset: '$name-android.apk',
    repository: 'DesCaldnd/$name',
    detachedRsa: appId == ibookAppId,
    verifySignature: (digest, signature) async {
      expect(digest, expectedDigest);
      expect(signature, detached);
      return authenticSignature;
    },
    sessionId: () => session,
    installedBuild: () async => installedBuild,
    check: (request) async {
      checks++;
      expect(request.installed.single.appId, appId);
      expect(
        request.installed.single.currentBuildNumber,
        Int64(installedBuild),
      );
      return CheckUpdatesResponse(availableUpdates: [release]);
    },
    download: (uri) async {
      if (uri.toString() == '${release.downloadUrl}.sig') {
        return UpdateResponse(HttpStatus.ok, Stream.value(detached));
      }
      downloads++;
      expect(uri.toString(), release.downloadUrl);
      return UpdateResponse(HttpStatus.ok, Stream.value(payload));
    },
    temporaryDirectory: () async => cache,
    launchInstaller: (file, build, version) async {
      launches++;
      expect(build, release.buildNumber.toInt());
      expect(version, release.version);
      expect(await file.readAsBytes(), payload);
      if (!permission) {
        throw PlatformException(code: 'install_permission_required');
      }
    },
  );

  test(
    'requests installed build and reuses a verified APK after Android settings',
    () async {
      final service = updater();
      final candidate = (await service.checkForUpdate())!;
      expect(candidate.installed, isTrue);
      expect(candidate.version, '1.2.1');
      permission = false;
      await expectLater(
        service.install(candidate),
        throwsA(isA<PlatformException>()),
      );
      permission = true;
      await service.install(candidate);
      expect(downloads, 1);
      expect(launches, 2);
      installedBuild = 4;
      expect(await service.checkForUpdate(), isNull);
      expect(checks, 2);
      await expectLater(
        service.install(candidate),
        throwsA(isA<UpdateException>()),
      );
      expect(launches, 2);
    },
  );

  test(
    'supports first install while requiring only a valid detached RSA signature',
    () async {
      installedBuild = 0;
      expect((await updater().checkForUpdate())?.installed, isFalse);
      final original = AppRelease.fromBuffer(release.writeToBuffer());
      release.downloadUrl = 'https://github.com/untrusted/example/file.apk';
      await expectLater(
        updater().checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      release = original;
      detached = List.filled(511, 88);
      await expectLater(
        updater().checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      detached = List.filled(512, 88);
      authenticSignature = false;
      await expectLater(
        updater().checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      release.signatureEd25519 = List.filled(64, 0);
      await expectLater(
        updater().checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      expect(downloads, 0);
      expect(launches, 0);
    },
  );

  test(
    'corrupt APK and a different hub session never reach Android installer',
    () async {
      final service = updater();
      final candidate = (await service.checkForUpdate())!;
      payload = [99];
      await expectLater(
        service.install(candidate),
        throwsA(isA<UpdateException>()),
      );
      expect(
        await cache.list(recursive: true).where((file) => file is File).isEmpty,
        isTrue,
      );
      session = 'other-session';
      await expectLater(
        service.install(candidate),
        throwsA(isA<UpdateException>()),
      );
      expect(downloads, 1);
      expect(launches, 0);
    },
  );

  test(
    'Buffer verifies an embedded Ed25519 signature and the Windows asset',
    () async {
      final algorithm = crypto.Ed25519();
      final signing = await algorithm.newKeyPair();
      final public = await signing.extractPublicKey();
      release
        ..appId = bufferAppId
        ..platform = DevicePlatform.DEVICE_PLATFORM_WINDOWS
        ..downloadUrl =
            'https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v1.2.1/OxwaldBuffer-windows-x64.exe'
        ..signatureEd25519 = (await algorithm.sign(
          expectedDigest,
          keyPair: signing,
        )).bytes;
      final service = CompanionUpdater(
        appId: bufferAppId,
        name: 'OxwaldBuffer',
        platform: DevicePlatform.DEVICE_PLATFORM_WINDOWS,
        asset: 'OxwaldBuffer-windows-x64.exe',
        repository: 'DesCaldnd/OxwaldBuffer',
        detachedRsa: false,
        verifySignature: (digest, signature) => algorithm.verify(
          digest,
          signature: crypto.Signature(signature, publicKey: public),
        ),
        sessionId: () => session,
        installedBuild: () async => installedBuild,
        check: (request) async {
          expect(request.installed.single.appId, bufferAppId);
          expect(
            request.installed.single.platform,
            DevicePlatform.DEVICE_PLATFORM_WINDOWS,
          );
          return CheckUpdatesResponse(availableUpdates: [release]);
        },
        download: (uri) async {
          downloads++;
          expect(uri.toString(), release.downloadUrl);
          return UpdateResponse(HttpStatus.ok, Stream.value(payload));
        },
        temporaryDirectory: () async => cache,
        launchInstaller: (file, build, version) async {
          launches++;
          expect(file.uri.pathSegments.last, 'OxwaldBuffer-windows-x64.exe');
          expect(await file.readAsBytes(), payload);
        },
      );
      final candidate = (await service.checkForUpdate())!;
      expect(downloads, 0);
      await service.install(candidate);
      expect(launches, 1);

      release.signatureEd25519 = List.filled(64, 0);
      await expectLater(
        service.checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      expect(downloads, 1);
    },
  );

  test('Food Ed25519 verifier signs the raw SHA-256 bytes', () async {
    final algorithm = crypto.Ed25519();
    final keyPair = await algorithm.newKeyPair();
    final publicKey = await keyPair.extractPublicKey();
    final signature = await algorithm.sign(expectedDigest, keyPair: keyPair);
    final encodedKey = base64.encode(publicKey.bytes);

    expect(
      await verifyEd25519Release(
        encodedKey,
        Uint8List.fromList(expectedDigest),
        Uint8List.fromList(signature.bytes),
      ),
      isTrue,
    );
    final corrupt = Uint8List.fromList(signature.bytes)..[0] ^= 0xff;
    expect(
      await verifyEd25519Release(
        encodedKey,
        Uint8List.fromList(expectedDigest),
        corrupt,
      ),
      isFalse,
    );
    expect(
      await verifyEd25519Release(
        'not-base64',
        Uint8List.fromList(expectedDigest),
        Uint8List.fromList(signature.bytes),
      ),
      isFalse,
    );
  });

  for (final (appId, name) in [
    (foodAppId, 'OxwaldFood'),
    (playerAppId, 'OxwaldPlayer'),
  ]) {
    test('$name uses its exact GitHub APK and inline Ed25519 signature', () async {
      installedBuild = 7;
      detached = List.filled(64, 42);
      release = AppRelease(
        appId: appId,
        platform: DevicePlatform.DEVICE_PLATFORM_ANDROID,
        version: '2.3.4',
        buildNumber: Int64(8),
        downloadUrl:
            'https://github.com/DesCaldnd/$name/releases/download/v2.3.4/$name-android.apk',
        sha256: sha256.convert(payload).toString(),
        signatureEd25519: detached,
      );
      final service = updater(appId: appId, name: name);
      final candidate = (await service.checkForUpdate())!;
      expect(candidate.installed, isTrue);
      expect(candidate.version, '2.3.4');
      await service.install(candidate);
      expect(downloads, 1);
      expect(launches, 1);

      release.downloadUrl =
          'https://github.com/DesCaldnd/$name/releases/download/v2.3.4/other.apk';
      await expectLater(
        updater(appId: appId, name: name).checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      release.downloadUrl =
          'https://github.com/DesCaldnd/$name/releases/download/v2.3.4/$name-android.apk';
      release.signatureEd25519 = List.filled(63, 42);
      await expectLater(
        updater(appId: appId, name: name).checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      release.signatureEd25519 = detached;
      authenticSignature = false;
      await expectLater(
        updater(appId: appId, name: name).checkForUpdate(),
        throwsA(isA<UpdateException>()),
      );
      expect(downloads, 1);
      expect(launches, 1);
    });
  }
}

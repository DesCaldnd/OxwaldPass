import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/updates/release_updater.dart';
import 'package:oxwald_pass/shell/update_center.dart';

const _apk = 'OxwaldPass-2.0.0.apk';
const _exe = 'OxwaldPass-2.0.0-Windows-x64.exe';
const _dmg = 'OxwaldPass-macos.dmg';
const _binary = [10, 20, 30, 40];
const _repo = 'DesCaldnd/OxwaldPass';
final _hash = sha256.convert(_binary).toString();

Map<String, Object> _asset(String name, {int size = 4, String? url}) => {
  'name': name,
  'size': size,
  'state': 'uploaded',
  'browser_download_url':
      url ?? 'https://github.com/$_repo/releases/download/v2.0.0/$name',
};

class _ReleaseFixture {
  _ReleaseFixture(this.directory);

  final Directory directory;
  final requests = <Uri>[];
  final launched = <File>[];
  List<Map<String, Object>> assets = [
    _asset(_apk),
    _asset(_exe),
    _asset(_dmg),
    _asset('SHA256SUMS'),
  ];
  String tag = 'v2.0.0';
  bool prerelease = false;
  int latestStatus = HttpStatus.ok;
  String? manifest;
  List<List<int>> chunks = [
    [10],
    [20, 30, 40],
  ];
  Exception? installerFailure;

  ReleaseUpdater updater([UpdatePlatform platform = UpdatePlatform.android]) =>
      ReleaseUpdater(
        platform: platform,
        request: (url) async {
          requests.add(url);
          switch (url.pathSegments.last) {
            case 'latest':
              return UpdateResponse(
                latestStatus,
                _text(
                  jsonEncode({
                    'tag_name': tag,
                    'prerelease': prerelease,
                    'draft': false,
                    'body': 'Описание релиза',
                    'assets': assets,
                  }),
                ),
              );
            case 'SHA256SUMS':
              return UpdateResponse(
                HttpStatus.ok,
                _text(
                  manifest ??
                      '${_hash.toUpperCase()} *$_apk\r\n$_hash  $_exe\r\n'
                      '$_hash  $_dmg\r\n',
                ),
              );
            case _apk:
            case _exe:
            case _dmg:
              return UpdateResponse(HttpStatus.ok, Stream.fromIterable(chunks));
            default:
              throw StateError('Unexpected URL ${url.path}');
          }
        },
        temporaryDirectory: () async => directory,
        launchInstaller: (file) async {
          final failure = installerFailure;
          if (failure != null) throw failure;
          expect(await file.readAsBytes(), orderedEquals(_binary));
          launched.add(file);
        },
      );

  Stream<List<int>> _text(String text) => Stream.value(utf8.encode(text));

  List<FileSystemEntity> get staging {
    final folder = Directory.fromUri(directory.uri.resolve('updates/'));
    return folder.existsSync() ? folder.listSync() : [];
  }
}

void main() {
  late _ReleaseFixture fixture;

  setUp(() async {
    fixture = _ReleaseFixture(
      await Directory.systemTemp.createTemp('pass-update-test-'),
    );
  });

  tearDown(() async {
    await fixture.directory.delete(recursive: true);
  });

  test(
    'latest check uses the public repo and exposes release details',
    () async {
      final update = await fixture.updater().checkForUpdate('1.10.0');

      expect(
        fixture.requests.single.toString(),
        'https://api.github.com/repos/$_repo/releases/latest',
      );
      expect(update!.version, '2.0.0');
      expect(
        update.releasePage.toString(),
        'https://github.com/$_repo/releases/tag/v2.0.0',
      );
      expect(update.notes, 'Описание релиза');
      expect(update.assetName, _apk);
      expect(update.downloadBytes, 4);
    },
  );

  test(
    'does not offer same version, downgrade, or build-only change',
    () async {
      final updater = fixture.updater();
      for (final installed in ['2.0.0', 'v2.0.0+10', '2.1.0', '10.0.0']) {
        expect(await updater.checkForUpdate(installed), isNull);
      }
      fixture.tag = 'v2.0.0+2';
      expect(await updater.checkForUpdate('2.0.0'), isNull);
    },
  );

  test('upgrades a prerelease to stable but skips prerelease tags', () async {
    final updater = fixture.updater();
    expect(await updater.checkForUpdate('2.0.0-rc.3'), isNotNull);
    fixture.tag = 'v3.0.0-rc.1';
    expect(await updater.checkForUpdate('2.0.0'), isNull);
    fixture.tag = 'v3.0.0';
    fixture.prerelease = true;
    expect(await updater.checkForUpdate('2.0.0'), isNull);
  });

  test(
    'rejects invalid SemVer and skips checking unsupported platforms',
    () async {
      await expectLater(
        fixture.updater().checkForUpdate('2.0.0+?'),
        throwsA(isA<UpdateException>()),
      );
      final unsupported = fixture.updater(UpdatePlatform.unsupported);
      expect(unsupported.isSupported, isFalse);
      expect(await unsupported.checkForUpdate('0.1.0'), isNull);
      expect(fixture.requests, isEmpty);
    },
  );

  test('handles no published release and reports request failures', () async {
    final updater = fixture.updater();
    fixture.latestStatus = HttpStatus.notFound;
    expect(await updater.checkForUpdate('1.0.0'), isNull);
    fixture.latestStatus = HttpStatus.forbidden;
    await expectLater(
      updater.checkForUpdate('1.0.0'),
      throwsA(isA<UpdateException>()),
    );
  });

  for (final (platform, name) in [
    (UpdatePlatform.android, _apk),
    (UpdatePlatform.windows, _exe),
    (UpdatePlatform.macos, _dmg),
  ]) {
    test(
      'verifies and launches the ${platform.name} asset with byte progress',
      () async {
        final updater = fixture.updater(platform);
        final update = (await updater.checkForUpdate('1.0.0'))!;
        final progress = <double>[];

        await updater.downloadAndInstall(update, onProgress: progress.add);

        expect(fixture.requests.map((url) => url.pathSegments.last), [
          'latest',
          'SHA256SUMS',
          name,
        ]);
        expect(progress, [0, 0.25, 1]);
        expect(fixture.launched.single.uri.pathSegments.last, name);
        expect(await fixture.launched.single.exists(), isTrue);
      },
    );
  }

  test('rejects missing, duplicate, foreign, and unsafe assets', () async {
    final updater = fixture.updater();
    final checksums = _asset('SHA256SUMS');
    for (final assets in [
      [checksums],
      [checksums, _asset(_apk), _asset('second.apk')],
      [
        checksums,
        _asset(
          _apk,
          url:
              'https://github.com/another/project/releases/download/v2.0.0/$_apk',
        ),
      ],
      [
        checksums,
        _asset(
          _apk,
          url: 'http://github.com/$_repo/releases/download/v2.0.0/$_apk',
        ),
      ],
      [checksums, _asset('../$_apk')],
      [checksums, _asset('CON.apk')],
      [_asset(_apk)],
    ]) {
      fixture.assets = assets;
      await expectLater(
        updater.checkForUpdate('1.0.0'),
        throwsA(isA<UpdateException>()),
      );
    }
    expect(fixture.staging, isEmpty);
    expect(
      fixture.requests.every((url) => url.pathSegments.last == 'latest'),
      isTrue,
    );
  });

  test(
    'rejects missing or duplicate checksum before downloading installer',
    () async {
      final updater = fixture.updater();
      final update = (await updater.checkForUpdate('1.0.0'))!;
      for (final manifest in [
        '$_hash  $_exe',
        '$_hash  $_apk\n$_hash  $_apk',
      ]) {
        fixture.manifest = manifest;
        await expectLater(
          updater.downloadAndInstall(update),
          throwsA(isA<UpdateException>()),
        );
      }
      expect(fixture.requests.map((url) => url.pathSegments.last), [
        'latest',
        'SHA256SUMS',
        'SHA256SUMS',
      ]);
      expect(fixture.launched, isEmpty);
      expect(fixture.staging, isEmpty);
    },
  );

  test(
    'rejects corrupted, oversized, and truncated installers and cleans up',
    () async {
      final updater = fixture.updater();
      final update = (await updater.checkForUpdate('1.0.0'))!;
      for (final payload in [
        [10, 20, 30, 41],
        [10, 20, 30, 40, 50],
        [10, 20, 30],
      ]) {
        fixture.chunks = [payload];
        await expectLater(
          updater.downloadAndInstall(update),
          throwsA(isA<UpdateException>()),
        );
        expect(fixture.staging, isEmpty);
      }
      expect(fixture.launched, isEmpty);
    },
  );

  test('cleans up after launch failure and allows a retry', () async {
    final updater = fixture.updater();
    final update = (await updater.checkForUpdate('1.0.0'))!;
    final failure = Exception('Install permission required');
    fixture.installerFailure = failure;

    await expectLater(
      updater.downloadAndInstall(update),
      throwsA(same(failure)),
    );
    expect(fixture.staging, isEmpty);

    fixture.installerFailure = null;
    await updater.downloadAndInstall(update);
    expect(fixture.launched, hasLength(1));
  });

  testWidgets(
    'macOS explains manual installation and reopens the verified disk image',
    (tester) async {
      final controller = UpdateController(
        fixture.updater(UpdatePlatform.macos),
        () async => '1.0.0',
      );
      addTearDown(controller.dispose);
      await tester.runAsync(controller.check);
      await tester.pumpWidget(
        MaterialApp(
          theme: OxwaldTheme.light(),
          home: Scaffold(body: UpdateCenter(controller: controller)),
        ),
      );
      expect(find.text('Скачать и открыть DMG'), findsOneWidget);
      expect(find.text('Скачать DMG вручную на GitHub'), findsOneWidget);

      await tester.runAsync(controller.install);
      await tester.pump();
      expect(find.text('Открыть DMG снова'), findsOneWidget);
      expect(
        find.textContaining('перетащите приложение из образа'),
        findsOneWidget,
      );

      await tester.runAsync(controller.install);
      expect(fixture.launched, hasLength(2));
      expect(
        fixture.requests.where((url) => url.pathSegments.last == _dmg),
        hasLength(1),
      );
    },
  );

  test('does not hand off a macOS image with a mismatched checksum', () async {
    final updater = fixture.updater(UpdatePlatform.macos);
    final update = (await updater.checkForUpdate('1.0.0'))!;
    fixture.chunks = [
      [10, 20, 30, 41],
    ];

    await expectLater(
      updater.downloadAndInstall(update),
      throwsA(isA<UpdateException>()),
    );
    expect(fixture.launched, isEmpty);
    expect(fixture.staging, isEmpty);
  });

  testWidgets(
    'continues installation without redownloading after Android permission',
    (tester) async {
      final controller = UpdateController(
        fixture.updater(),
        () async => '1.0.0',
      );
      addTearDown(controller.dispose);
      await tester.runAsync(() async {
        await controller.check();
        fixture.installerFailure = PlatformException(
          code: 'install_permission_required',
        );
        await controller.install();
      });
      expect(controller.awaitingInstallPermission, isTrue);
      expect(controller.installerOpened, isFalse);
      expect(fixture.staging, hasLength(1));
      await tester.pumpWidget(
        MaterialApp(
          theme: OxwaldTheme.light(),
          home: Scaffold(body: UpdateCenter(controller: controller)),
        ),
      );
      expect(find.text('Продолжить установку'), findsOneWidget);

      fixture.installerFailure = null;
      await tester.runAsync(() async {
        await controller.check();
        expect(controller.awaitingInstallPermission, isTrue);
        await controller.install();
      });
      await tester.pump();
      expect(controller.installerOpened, isTrue);
      expect(controller.awaitingInstallPermission, isFalse);
      expect(find.text('Открыть установщик снова'), findsOneWidget);
      expect(fixture.launched.single.uri.pathSegments.last, _apk);
      expect(
        fixture.requests.where((url) => url.pathSegments.last == _apk),
        hasLength(1),
      );
    },
  );

  test('reuses the verified APK after the updater is recreated', () async {
    final first = fixture.updater();
    final update = (await first.checkForUpdate('1.0.0'))!;
    final permission = PlatformException(code: 'install_permission_required');
    fixture.installerFailure = permission;
    await expectLater(
      first.downloadAndInstall(update),
      throwsA(same(permission)),
    );
    first.close();

    final replacement = fixture.updater();
    fixture.installerFailure = null;
    final refreshed = (await replacement.checkForUpdate('1.0.0'))!;
    await replacement.downloadAndInstall(refreshed);
    expect(fixture.launched, hasLength(1));
    expect(
      fixture.requests.where((url) => url.pathSegments.last == _apk),
      hasLength(1),
    );
  });

  test(
    'redownloads a cached APK with invalid contents before installation',
    () async {
      final updater = fixture.updater();
      final update = (await updater.checkForUpdate('1.0.0'))!;
      final permission = PlatformException(code: 'install_permission_required');
      fixture.installerFailure = permission;
      await expectLater(
        updater.downloadAndInstall(update),
        throwsA(same(permission)),
      );
      final cached = File.fromUri(fixture.staging.single.uri.resolve(_apk));
      await cached.writeAsBytes([10, 20, 30, 41]);

      fixture.installerFailure = null;
      await updater.downloadAndInstall(update);
      expect(fixture.launched, hasLength(1));
      expect(
        fixture.requests.where((url) => url.pathSegments.last == _apk),
        hasLength(2),
      );
    },
  );

  test(
    'prevents a duplicate installation while a download is in progress',
    () async {
      final updater = fixture.updater();
      final update = (await updater.checkForUpdate('1.0.0'))!;
      final pending = updater.downloadAndInstall(update);
      await expectLater(
        updater.downloadAndInstall(update),
        throwsA(isA<UpdateException>()),
      );
      await pending;
      expect(fixture.launched, hasLength(1));
    },
  );
}

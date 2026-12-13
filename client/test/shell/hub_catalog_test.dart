import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:grpc/grpc.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/shell/hub_catalog.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

class _Apps extends AppsServiceBase {
  final manifests = [
    AppManifest(appId: 'oxwald-pass', name: 'OxwaldPass'),
    AppManifest(appId: 'hub-alias', androidPackage: 'ru.oxwald.pass'),
  ];

  @override
  Future<ListAppsResponse> listApps(
    ServiceCall call,
    ListAppsRequest request,
  ) async {
    expect(request.tierFilter, AppTier.APP_TIER_ECOSYSTEM);
    return ListAppsResponse(apps: manifests);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('macOS Buffer discovery and launch use the installed bundle', () async {
    final service = _Apps();
    final server = Server.create(services: [service]);
    await server.serve(address: InternetAddress.loopbackIPv4, port: 0);
    addTearDown(server.shutdown);
    final api = PassApi(
      issuer: Uri.parse('http://127.0.0.1:${server.port}/pass'),
    );
    addTearDown(api.close);
    api.session.value = PassSession(
      accessToken: 'access',
      refreshToken: 'refresh',
      expiresAt: DateTime.now().add(const Duration(minutes: 5)),
      sessionId: 'session',
      user: {'id': 'user'},
    );
    final catalog = PassHubCatalog(
      api,
      platform: DevicePlatform.DEVICE_PLATFORM_MACOS,
    );
    final app = AppManifest(
      appId: 'oxwald.buffer',
      uriScheme: 'oxwald-buffer',
      platforms: [DevicePlatform.DEVICE_PLATFORM_MACOS],
    );
    service.manifests.add(app);
    const channel = MethodChannel('ru.oxwald.pass/updates');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    var build = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'bufferBuildNumber':
          return build;
        case 'openBuffer':
          return build > 0;
        default:
          fail(call.method);
      }
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    expect((await catalog.listApps()).single.installed, isFalse);
    build = 11;
    expect((await catalog.listApps()).single.installed, isTrue);
    expect(await catalog.openApp(app), isTrue);
    build = 0;
    expect(await catalog.openApp(app), isFalse);
    expect((await catalog.listApps()).single.installed, isFalse);
  });

  test('Android detects and opens the canonical Player package', () async {
    final service = _Apps();
    final server = Server.create(services: [service]);
    await server.serve(address: InternetAddress.loopbackIPv4, port: 0);
    addTearDown(server.shutdown);
    final api = PassApi(
      issuer: Uri.parse('http://127.0.0.1:${server.port}/pass'),
    );
    addTearDown(api.close);
    api.session.value = PassSession(
      accessToken: 'access',
      refreshToken: 'refresh',
      expiresAt: DateTime.now().add(const Duration(minutes: 5)),
      sessionId: 'session',
      user: {'id': 'user'},
    );
    final catalog = PassHubCatalog(
      api,
      platform: DevicePlatform.DEVICE_PLATFORM_ANDROID,
    );
    final calls = <MethodCall>[];
    const channel = MethodChannel('ru.oxwald.pass/launch');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return true;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final player = AppManifest(
      appId: 'oxwald.player',
      name: 'OxwaldPlayer',
      androidPackage: 'com.oxwald.player',
      uriScheme: 'oxwald-player',
      platforms: [DevicePlatform.DEVICE_PLATFORM_ANDROID],
    );
    service.manifests.add(player);

    final card = ActivityCard(
      appId: player.appId,
      deepLink: 'oxwald-player://open',
    );
    final app = (await catalog.listApps()).single;
    expect(app.supported, isTrue);
    expect(app.installed, isTrue);
    expect(await catalog.openApp(player), isTrue);
    expect(await catalog.openActivity(player, card), isTrue);
    final impostor = AppManifest(
      appId: 'other.app',
      androidPackage: 'com.oxwald.player',
    );
    expect(await catalog.openApp(impostor), isFalse);
    final wrongPackage = AppManifest(
      appId: player.appId,
      androidPackage: 'ru.oxwald.player',
    );
    expect(await catalog.openApp(wrongPackage), isFalse);
    expect(calls.map((call) => call.method), [
      'isInstalled',
      'openApp',
      'openUri',
    ]);
    expect(
      calls.map((call) => call.arguments['packageName']),
      List.filled(3, 'com.oxwald.player'),
    );
  });

  test(
    'the server catalog omits the running hub and keeps companion apps',
    () async {
      final service = _Apps();
      final server = Server.create(services: [service]);
      await server.serve(address: InternetAddress.loopbackIPv4, port: 0);
      addTearDown(server.shutdown);
      final api = PassApi(
        issuer: Uri.parse('http://127.0.0.1:${server.port}/pass'),
      );
      addTearDown(api.close);
      api.session.value = PassSession(
        accessToken: 'access',
        refreshToken: 'refresh',
        expiresAt: DateTime.now().add(const Duration(minutes: 5)),
        sessionId: 'session',
        user: {'id': 'user'},
      );
      final catalog = PassHubCatalog(api);

      expect(await catalog.listApps(), isEmpty);

      service.manifests.add(
        AppManifest(
          appId: 'oxwald-player',
          name: 'OxwaldPlayer',
          androidPackage: 'ru.oxwald.player',
        ),
      );
      final app = (await catalog.listApps()).single;
      expect(app.manifest.appId, 'oxwald-player');
      expect(app.supported, isFalse);
      expect(app.installed, isFalse);
    },
  );
}

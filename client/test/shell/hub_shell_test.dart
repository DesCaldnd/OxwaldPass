import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/core/updates/companion_updater.dart';
import 'package:oxwald_pass/core/updates/release_updater.dart';
import 'package:oxwald_pass/shell/hub_catalog.dart';
import 'package:oxwald_pass/shell/hub_shell.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

class _CatalogFixture implements HubCatalog {
  final app = AppManifest(
    appId: 'player',
    name: 'OxwaldPlayer',
    accentHex: '#FBBF24',
  );
  final launches = <String>[];
  bool failActivity = false;
  bool appInstalled = true;

  @override
  Future<List<CatalogApp>> listApps() async => [
    (manifest: app, installed: appInstalled, supported: true),
  ];

  @override
  Future<List<ActivityCard>> listActivity() async {
    if (failActivity) throw const SocketException('Offline');
    return [
      ActivityCard(
        appId: 'player',
        title: 'Продолжить книгу',
        subtitle: 'Глава 7',
        deepLink: 'oxwald-player://open/book/7',
        progress: 0.62,
      ),
    ];
  }

  @override
  Future<bool> openApp(AppManifest app) async {
    launches.add(app.appId);
    return true;
  }

  @override
  Future<bool> openActivity(AppManifest app, ActivityCard card) async {
    launches.add(card.deepLink);
    return true;
  }
}

ReleaseUpdater _updater({bool hasUpdate = true}) => ReleaseUpdater(
  platform: UpdatePlatform.android,
  request: (_) async {
    Map<String, Object> asset(String name) => {
      'name': name,
      'size': 10000000,
      'state': 'uploaded',
      'browser_download_url':
          'https://github.com/DesCaldnd/OxwaldPass/releases/download/v2.0.0/$name',
    };

    return UpdateResponse(
      HttpStatus.ok,
      Stream.value(
        utf8.encode(
          jsonEncode({
            'tag_name': hasUpdate ? 'v2.0.0' : 'v1.0.0',
            'body': 'Обновлён Центр обновлений.',
            'assets': [asset('OxwaldPass-android.apk'), asset('SHA256SUMS')],
          }),
        ),
      ),
    );
  },
  temporaryDirectory: () async => throw StateError('Unexpected download'),
  launchInstaller: (_) async => throw StateError('Unexpected launch'),
);

Future<void> _render(
  WidgetTester tester, {
  required Size size,
  required _CatalogFixture catalog,
  bool hasUpdate = true,
  bool owner = false,
  int updatesRequest = 0,
  CompanionUpdater? playerUpdater,
  Map<HubDestination, WidgetBuilder> screens = const {},
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = size;
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(
    MaterialApp(
      theme: OxwaldTheme.dark(accent: OxwaldAccents.id),
      home: HubShell(
        session: PassSession(
          accessToken: 'test',
          refreshToken: 'test',
          expiresAt: DateTime.utc(2030),
          sessionId: '1',
          user: {'id': '1', 'display_name': 'Алексей', 'is_owner': owner},
        ),
        catalog: catalog,
        updater: _updater(hasUpdate: hasUpdate),
        installedVersion: () async => '1.0.0',
        onLogout: () async {},
        screens: screens,
        updatesRequest: updatesRequest,
        playerUpdater: playerUpdater,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('a Player release notice can open its update panel', (
    tester,
  ) async {
    final requests = <CheckUpdatesRequest>[];
    final player = CompanionUpdater(
      appId: playerAppId,
      name: 'OxwaldPlayer',
      asset: 'OxwaldPlayer-android.apk',
      repository: 'DesCaldnd/OxwaldPlayer',
      detachedRsa: false,
      verifySignature: (_, _) async => false,
      sessionId: () => '1',
      installedBuild: () async => 4111,
      check: (request) async {
        requests.add(request);
        return CheckUpdatesResponse();
      },
      download: (_) async => throw StateError('Unexpected download'),
      temporaryDirectory: () async => throw StateError('Unexpected download'),
      launchInstaller: (_, _, _) async => throw StateError('Unexpected launch'),
    );
    await _render(
      tester,
      size: const Size(390, 844),
      catalog: _CatalogFixture(),
      hasUpdate: false,
      updatesRequest: 1,
      playerUpdater: player,
    );
    expect(find.text('Центр обновлений'), findsOneWidget);
    expect(find.text('OxwaldPlayer'), findsOneWidget);
    expect(find.text('Новых релизов OxwaldPlayer нет.'), findsOneWidget);
    expect(requests, hasLength(1));
    expect(requests.single.installed.single.appId, playerAppId);
    expect(requests.single.installed.single.currentBuildNumber.toInt(), 4111);
  });

  testWidgets(
    'notification opens Center at launch and again in a running hub',
    (tester) async {
      final catalog = _CatalogFixture();
      const size = Size(390, 844);
      await _render(tester, size: size, catalog: catalog, updatesRequest: 1);
      expect(find.text('Центр обновлений'), findsOneWidget);
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(find.text('Центр обновлений'), findsNothing);
      await _render(tester, size: size, catalog: catalog, updatesRequest: 2);
      expect(find.text('Центр обновлений'), findsOneWidget);
    },
  );

  testWidgets('resuming the hub activates Continue after app installation', (
    tester,
  ) async {
    final catalog = _CatalogFixture()..appInstalled = false;
    await _render(
      tester,
      size: const Size(390, 844),
      catalog: catalog,
      hasUpdate: false,
    );
    expect(find.text('Не установлено'), findsOneWidget);
    await tester.tap(find.text('Продолжить книгу'));
    expect(catalog.launches, isEmpty);

    catalog.appInstalled = true;
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.text('Не установлено'), findsNothing);
    await tester.tap(find.text('Продолжить книгу'));
    await tester.pumpAndSettle();
    expect(catalog.launches, ['oxwald-player://open/book/7']);
  });

  testWidgets(
    'phone opens the update center from the home banner and returns',
    (tester) async {
      await _render(
        tester,
        size: const Size(390, 844),
        catalog: _CatalogFixture(),
      );
      expect(find.text('Доступно обновление OxwaldPass 2.0.0'), findsOneWidget);

      await tester.tap(find.text('Открыть'));
      await tester.pumpAndSettle();
      expect(find.text('Центр обновлений'), findsOneWidget);
      expect(find.text('Обновить'), findsOneWidget);
      expect(find.text('Проверка SHA-256 перед установкой'), findsOneWidget);

      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(find.text('Центр обновлений'), findsNothing);
      expect(find.text('Алексей'), findsOneWidget);
    },
  );

  testWidgets('phone opens the update center under Я and Приложения', (
    tester,
  ) async {
    await _render(
      tester,
      size: const Size(390, 844),
      catalog: _CatalogFixture(),
      hasUpdate: false,
    );

    await tester.tap(find.text('Я'));
    await tester.pumpAndSettle();
    expect(find.text('ПРИЛОЖЕНИЯ'), findsOneWidget);
    await tester.tap(find.text('Центр обновлений'));
    await tester.pumpAndSettle();
    expect(find.text('Установлена актуальная версия 1.0.0'), findsOneWidget);
    await tester.tap(find.byTooltip('Назад'));
    await tester.pumpAndSettle();
    expect(find.text('Выйти'), findsOneWidget);
  });

  testWidgets(
    'desktop exposes the owner destination and uses registered screens',
    (tester) async {
      await _render(
        tester,
        size: const Size(1280, 800),
        catalog: _CatalogFixture(),
        owner: true,
        screens: {
          HubDestination.admin: (_) => const Text('Панель владельца'),
          HubDestination.pulse: (_) => const Text('Данные Pulse'),
        },
      );
      final wordmark = find.text('OxwaldPass');
      expect(wordmark, findsOneWidget);
      final renderedWordmark = tester.widget<RichText>(
        find.descendant(of: wordmark, matching: find.byType(RichText)),
      );
      expect(
        renderedWordmark.text.style?.decoration,
        anyOf(isNull, TextDecoration.none),
      );
      await tester.tap(find.text('Pulse'));
      await tester.pumpAndSettle();
      expect(find.text('Данные Pulse'), findsOneWidget);

      await tester.tap(find.text('Админка'));
      await tester.pumpAndSettle();
      expect(find.text('Панель владельца'), findsOneWidget);
    },
  );

  testWidgets('home launches an installed app and its activity link', (
    tester,
  ) async {
    final catalog = _CatalogFixture();
    await _render(tester, size: const Size(390, 844), catalog: catalog);
    await tester.tap(find.text('Продолжить книгу'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('OxwaldPlayer').last);
    await tester.pumpAndSettle();
    expect(catalog.launches, ['oxwald-player://open/book/7', 'player']);
  });

  testWidgets('activity load errors preserve access to apps', (tester) async {
    final catalog = _CatalogFixture()..failActivity = true;
    await _render(tester, size: const Size(390, 844), catalog: catalog);
    expect(find.text('Не удалось загрузить активность.'), findsOneWidget);
    expect(find.text('OxwaldPlayer'), findsOneWidget);
  });
}

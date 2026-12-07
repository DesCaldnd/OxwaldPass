import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/features/feed/feed_data.dart';
import 'package:oxwald_pass/features/feed/feed_screen.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

class _Data implements FeedDataSource {
  final stream = StreamController<proto.Notification>.broadcast();
  final read = <String>[];
  final executed = <(String, String)>[];
  final opened = <String>[];
  final saved = <proto.AutomationRule>[];
  final catalog = [
    proto.AppManifest(
      appId: 'player',
      name: 'OxwaldPlayer',
      uriScheme: 'oxwald-player',
      emittedEvents: [proto.EventDescriptor(eventType: 'play_finished')],
      supportedActions: [
        proto.ActionDescriptor(actionId: 'play', title: 'Запустить'),
      ],
    ),
  ];

  @override
  Stream<proto.Notification> notifications(DateTime since) => stream.stream;

  @override
  Future<List<proto.AppManifest>> apps() async => catalog;

  @override
  Future<bool> execute(String notificationId, String buttonId) async {
    executed.add((notificationId, buttonId));
    return true;
  }

  @override
  Future<void> markRead(List<String> ids) async => read.addAll(ids);

  @override
  Future<bool> open(proto.AppManifest app, String link) async {
    opened.add(link);
    return true;
  }

  @override
  Future<List<proto.AutomationRule>> rules() async => [
    if (saved.isNotEmpty)
      saved.last
    else
      proto.AutomationRule(
        ruleId: 'rule1',
        name: 'Повторять',
        sourceAppId: 'player',
        eventType: 'play_finished',
        targetAppId: 'player',
        actionId: 'play',
        enabled: true,
      ),
  ];

  @override
  Future<proto.AutomationRule> saveRule(proto.AutomationRule rule) async {
    saved.add(rule);
    return rule;
  }
}

Future<void> _show(
  WidgetTester tester,
  _Data source, {
  VoidCallback? openUpdates,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      theme: OxwaldTheme.dark(accent: OxwaldAccents.id),
      home: Scaffold(
        body: FeedScreen.withSource(source: source, openUpdates: openUpdates),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  for (final appId in [
    'oxwald.ibook',
    'oxwald.player',
    'oxwald-pass',
    'Oxwald.NewApp',
  ]) {
    testWidgets(
      'a reserved Android release notice for $appId opens local updates only',
      (tester) async {
        final source = _Data();
        var navigations = 0;
        await _show(tester, source, openUpdates: () => navigations++);
        source.stream.add(
          proto.Notification(
            notificationId: 'imitation',
            appId: 'other',
            collapseKey: 'app-release:$appId:android:1.2.1',
            title: 'Постороннее уведомление',
          ),
        );
        source.stream.add(
          proto.Notification(
            notificationId: 'desktop-release',
            appId: appId,
            collapseKey: 'app-release:$appId:windows:1.2.1',
            title: 'Обновление на компьютере',
          ),
        );
        source.stream.add(
          proto.Notification(
            notificationId: 'android-release',
            appId: appId,
            collapseKey: 'app-release:$appId:android:1.2.1',
            title: 'Доступна версия 1.2.1',
          ),
        );
        await tester.pumpAndSettle();
        final action = find.text('Центр обновлений');
        expect(action, findsOneWidget);
        await tester.ensureVisible(action);
        await tester.tap(action);
        await tester.pumpAndSettle();
        expect(navigations, 1);
        expect(source.read, ['android-release']);
        expect(source.opened, isEmpty);
        expect(source.executed, isEmpty);
        await tester.pumpWidget(const SizedBox.shrink());
        await source.stream.close();
      },
    );
  }

  test(
    'builds a deep link only for declared app actions and valid payloads',
    () {
      final app = _Data().catalog.single;
      final button = proto.NotificationActionButton(
        actionId: 'play',
        payloadJson: '{"book":6}',
      );
      final uri = Uri.parse(notificationActionLink(app, button)!);
      expect(uri.scheme, 'oxwald-player');
      expect(uri.host, 'action');
      expect(uri.pathSegments, ['play']);
      expect(
        jsonDecode(
          utf8.decode(base64Url.decode(uri.queryParameters['payload']!)),
        ),
        {'book': 6},
      );
      button.payloadJson = '[]';
      expect(notificationActionLink(app, button), isNull);
      button.actionId = 'undefined';
      button.payloadJson = '{}';
      expect(notificationActionLink(app, button), isNull);
    },
  );

  testWidgets(
    'displays live notifications, executes actions and marks remaining items read',
    (tester) async {
      final source = _Data();
      await _show(tester, source);
      source.stream.add(
        proto.Notification(
          notificationId: 'n1',
          appId: 'player',
          title: 'Книга загружена',
          actionButtons: [
            proto.NotificationActionButton(
              id: 'b1',
              actionId: 'play',
              label: 'Воспроизвести',
            ),
          ],
        ),
      );
      source.stream.add(
        proto.Notification(
          notificationId: 'n2',
          appId: 'player',
          title: 'Синхронизация завершена',
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Уведомления · 2'), findsOneWidget);
      await tester.tap(find.text('Воспроизвести'));
      await tester.pumpAndSettle();
      expect(source.executed, [('n1', 'b1')]);
      expect(source.opened.single, startsWith('oxwald-player://action/play'));

      await tester.tap(find.text('Прочитать всё'));
      await tester.pumpAndSettle();
      expect(source.read, ['n2']);
      expect(find.text('Уведомления · 2'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
      await source.stream.close();
    },
  );

  testWidgets('persists a rule toggle and edits the existing rule', (
    tester,
  ) async {
    final source = _Data();
    await _show(tester, source);
    await tester.tap(find.text('Автоматизации · 1'));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(OxwaldSwitch));
    await tester.pumpAndSettle();
    expect(source.saved.single.enabled, isFalse);

    await tester.tap(find.text('Повторять'));
    await tester.pumpAndSettle();
    expect(find.text('Редактировать правило'), findsOneWidget);
    await tester.enterText(find.byType(TextField).first, 'Слушать снова');
    final save = find.text('Сохранить правило');
    await tester.ensureVisible(save);
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(source.saved.last.ruleId, 'rule1');
    expect(source.saved.last.name, 'Слушать снова');
    expect(source.saved.last.enabled, isFalse);
    await tester.pumpWidget(const SizedBox.shrink());
    await source.stream.close();
  });
}

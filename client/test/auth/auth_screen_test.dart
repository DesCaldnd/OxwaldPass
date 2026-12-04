import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/features/auth/auth_screen.dart';

class _MemorySession implements SessionStorage {
  @override
  Future<String?> read(String issuer) async => null;
  @override
  Future<void> write(String issuer, String value) async {}
  @override
  Future<void> delete(String issuer) async {}
}

http.Response _json(JsonObject value, [int status = 200]) =>
    http.Response(jsonEncode(value), status);

final _tokens = <String, Object?>{
  'access_token': 'access-a',
  'refresh_token': 'refresh-a',
  'expires_in': 900,
  'session_id': 'session-id',
  'user': {'id': 'user-id', 'display_name': 'Test'},
};

Finder _field(String key) => find.descendant(
  of: find.byKey(ValueKey(key)),
  matching: find.byType(EditableText),
);

Future<void> _tap(WidgetTester tester, String label) async {
  final finder = find.text(label);
  await tester.ensureVisible(finder);
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _type(WidgetTester tester, String key, String value) async {
  final finder = _field(key);
  await tester.ensureVisible(finder);
  await tester.enterText(finder, value);
}

Future<PassApi> _open(
  WidgetTester tester,
  Future<http.Response> Function(http.Request) handler, {
  Size size = const Size(390, 844),
  String? invite,
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final api = PassApi(client: MockClient(handler), storage: _MemorySession());
  addTearDown(api.close);
  await tester.pumpWidget(
    MaterialApp(
      theme: OxwaldTheme.dark(),
      home: AuthScreen(api: api, initialInviteCode: invite),
    ),
  );
  await tester.pumpAndSettle();
  return api;
}

void main() {
  testWidgets('password login steps up to TOTP on compact layouts', (
    tester,
  ) async {
    final inputs = <JsonObject>[];
    final api = await _open(tester, (request) async {
      expect(request.url.path, '/pass/api/v1/auth/login');
      inputs.add(jsonDecode(request.body) as JsonObject);
      if (inputs.length == 1) return _json({'error': 'totp_required'}, 401);
      return _json(_tokens);
    });
    await _type(tester, 'login-identifier', ' demo ');
    await _type(tester, 'login-password', 'password');
    await _tap(tester, 'Войти в аккаунт');
    expect(find.text('Код 2FA TOTP'), findsOneWidget);
    await _type(tester, 'login-totp', '123 456');
    await _tap(tester, 'Подтвердить вход');
    expect(inputs.first['totp_code'], isNull);
    expect(inputs.last['identifier'], 'demo');
    expect(inputs.last['totp_code'], '123456');
    expect(api.session.value?.userId, 'user-id');
  });

  testWidgets('invite link pre-fills desktop registration', (tester) async {
    final api = await _open(
      tester,
      (request) async {
        if (request.method == 'GET') return _json({'mode': 'INVITE_ONLY'});
        final body = jsonDecode(request.body) as JsonObject;
        expect(body['invite_code'], 'OXW-ABCD');
        expect(body['username'], 'member');
        return _json({'status': 'REGISTERED', 'tokens': _tokens}, 201);
      },
      size: const Size(1280, 800),
      invite: 'oxw-abcd',
    );
    expect(find.text('oxw-abcd'), findsOneWidget);
    await _type(tester, 'register-username', 'member');
    await _type(tester, 'register-email', 'member@example.test');
    await _type(tester, 'register-password', 'password');
    await _tap(tester, 'Зарегистрироваться');
    expect(api.session.value, isNotNull);
    expect(tester.takeException(), isNull);
  });

  testWidgets('approval requests do not create an authenticated session', (
    tester,
  ) async {
    final api = await _open(tester, (request) async {
      if (request.method == 'GET') return _json({'mode': 'APPROVAL_QUEUE'});
      final body = jsonDecode(request.body) as JsonObject;
      expect(body['invite_code'], isNull);
      return _json({'status': 'PENDING_APPROVAL'}, 202);
    });
    await _tap(tester, 'Регистрация');
    await _type(tester, 'register-username', 'member');
    await _type(tester, 'register-email', 'member@example.test');
    await _type(tester, 'register-password', 'password');
    await _tap(tester, 'Отправить заявку');
    expect(
      find.text('Заявка отправлена. Дождитесь решения владельца.'),
      findsOneWidget,
    );
    expect(api.session.value, isNull);
  });

  testWidgets('closed registration hides submission controls', (tester) async {
    await _open(tester, (_) async => _json({'mode': 'CLOSED'}));
    await _tap(tester, 'Регистрация');
    expect(find.text('Регистрация сейчас закрыта.'), findsOneWidget);
    expect(find.byKey(const ValueKey('register-username')), findsNothing);
  });
}

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/native_ingress.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/features/auth/auth_ingress.dart';

const _request = NativeSso(
  id: null,
  clientId: 'oxwald.ibook',
  codeChallenge: '1234567890123456789012345678901234567890123',
  scopes: ['openid', 'profile', 'email'],
  state: 'test-state',
  redirectUri: 'oxwald-sso://android',
);

class _IngressFixture extends NativeIngress {
  bool _pending = true;
  final results = <(String, String?)>[];

  @override
  void setEventsAvailableHandler(AsyncCallback? callback) {}

  @override
  Future<List<NativeEvent>> takeEvents() async {
    if (!_pending) return [];
    _pending = false;
    return [_request];
  }

  @override
  Future<bool> completeSso(
    NativeSso request, {
    String? authorizationCode,
  }) async {
    results.add((request.state, authorizationCode));
    return true;
  }
}

PassSession _session(String id) => PassSession(
  accessToken: 'access-$id',
  refreshToken: 'refresh-$id',
  expiresAt: DateTime.now().add(const Duration(minutes: 5)),
  sessionId: id,
  user: {'id': id, 'display_name': 'Тестовый пользователь'},
);

Future<void> _show(
  WidgetTester tester,
  PassApi api,
  _IngressFixture ingress,
) async {
  await tester.pumpWidget(
    MaterialApp(
      theme: OxwaldTheme.light(accent: OxwaldAccents.id),
      home: AuthIngress(api: api, ingress: ingress, child: const Scaffold()),
    ),
  );
  await tester.pumpAndSettle();
}

http.Response _challenge() => http.Response(
  jsonEncode({
    'challenge_id': 'consent-id',
    'app_name': 'OxwaldIBook',
    'app_tier': 'ECOSYSTEM',
    'requested_scopes': [
      {'title': 'Профиль'},
    ],
  }),
  200,
  headers: {'content-type': 'application/json; charset=utf-8'},
);

void main() {
  testWidgets(
    'Pass requests approval for the active account before returning an IBook code',
    (tester) async {
      final requests = <http.Request>[];
      final ingress = _IngressFixture();
      final api = PassApi(
        client: MockClient((request) async {
          requests.add(request);
          expect(request.headers['authorization'], 'Bearer access-signed-in');
          if (request.url.path.endsWith('/native-consent')) return _challenge();
          return http.Response('{"authorization_code":"single-use"}', 200);
        }),
      )..session.value = _session('signed-in');
      addTearDown(api.close);
      await _show(tester, api, ingress);

      expect(requests, hasLength(1));
      expect(jsonDecode(requests.single.body), {
        'client_id': 'oxwald.ibook',
        'redirect_uri': 'oxwald-sso://android',
        'code_challenge': _request.codeChallenge,
        'code_challenge_method': 'S256',
        'scopes': ['openid', 'profile', 'email'],
      });
      final consent = find.byType(OxwaldSsoButton);
      expect(
        tester.widget<OxwaldSsoButton>(consent).userName,
        'Тестовый пользователь',
      );
      expect(ingress.results, isEmpty);

      await tester.tap(consent);
      await tester.pumpAndSettle();
      expect(requests, hasLength(2));
      expect(jsonDecode(requests.last.body), {'approved': true});
      expect(ingress.results, [('test-state', 'single-use')]);
    },
  );

  testWidgets(
    'an approval cannot return an old account code after account change',
    (tester) async {
      final ingress = _IngressFixture();
      final approval = Completer<http.Response>();
      final api = PassApi(
        client: MockClient((request) async {
          if (request.url.path.endsWith('/native-consent')) return _challenge();
          return approval.future;
        }),
      )..session.value = _session('account-one');
      addTearDown(api.close);
      await _show(tester, api, ingress);
      await tester.tap(find.byType(OxwaldSsoButton));
      await tester.pumpAndSettle();
      expect(ingress.results, isEmpty);

      api.session.value = _session('account-two');
      approval.complete(
        http.Response('{"authorization_code":"old-account-code"}', 200),
      );
      await tester.pumpAndSettle();
      expect(ingress.results, [('test-state', null)]);
    },
  );

  testWidgets(
    'signed-out Pass never starts account consent or returns account data',
    (tester) async {
      final ingress = _IngressFixture();
      final api = PassApi(
        client: MockClient(
          (_) async => throw StateError('Unexpected consent request'),
        ),
      );
      addTearDown(api.close);
      await _show(tester, api, ingress);
      expect(find.byType(OxwaldSsoButton), findsNothing);
      expect(ingress.results, isEmpty);
    },
  );
}

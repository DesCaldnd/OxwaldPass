import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_pass/core/pass_api.dart';

class _MemorySession implements SessionStorage {
  final values = <String, String>{};

  @override
  Future<String?> read(String issuer) async => values[issuer];

  @override
  Future<void> write(String issuer, String value) async {
    values[issuer] = value;
  }

  @override
  Future<void> delete(String issuer) async {
    values.remove(issuer);
  }
}

http.Response _json(JsonObject value, [int status = 200]) =>
    http.Response(jsonEncode(value), status);

JsonObject _tokens({int ttl = 900}) => {
  'access_token': 'access-a',
  'refresh_token': 'refresh-a',
  'expires_in': ttl,
  'session_id': 'session-id',
  'user': {'id': 'user-id', 'display_name': 'Test', 'is_owner': true},
};

void main() {
  test(
    'login persists an issuer-specific session and supplies Bearer auth',
    () async {
      final storage = _MemorySession();
      final api = PassApi(
        issuer: Uri.parse('https://example.test/pass/'),
        storage: storage,
        client: MockClient((request) async {
          expect(request.url.host, 'example.test');
          expect(request.followRedirects, isFalse);
          if (request.url.path == '/pass/api/v1/auth/login') {
            expect(request.headers['authorization'], isNull);
            expect(jsonDecode(request.body), {
              'identifier': 'test',
              'password': 'password',
              'totp_code': '123456',
            });
            return _json(_tokens());
          }
          expect(request.url.path, '/pass/api/v1/sessions');
          expect(request.url.queryParameters, {'limit': '2'});
          expect(request.headers['authorization'], 'Bearer access-a');
          return _json({'sessions': []});
        }),
      );
      addTearDown(api.close);
      await api.login(
        identifier: 'test',
        password: 'password',
        totpCode: '123456',
      );
      expect(api.session.value?.isOwner, isTrue);
      expect(await api.request('GET', '/sessions?limit=2'), {'sessions': []});

      final reopened = PassApi(issuer: api.issuer, storage: storage);
      final other = PassApi(
        issuer: Uri.parse('https://other.test/pass'),
        storage: storage,
      );
      addTearDown(reopened.close);
      addTearDown(other.close);
      await reopened.restore();
      await other.restore();
      expect(reopened.session.value?.displayName, 'Test');
      expect(other.session.value, isNull);
    },
  );

  test(
    'concurrent requests share one refresh and logout revokes the latest token',
    () async {
      final storage = _MemorySession();
      var refreshCount = 0;
      var revokeCount = 0;
      final api = PassApi(
        storage: storage,
        client: MockClient((request) async {
          if (request.url.path.endsWith('/login')) {
            return _json(_tokens(ttl: 1));
          }
          if (request.url.path.endsWith('/token')) {
            refreshCount++;
            expect(request.bodyFields, {
              'grant_type': 'refresh_token',
              'refresh_token': 'refresh-a',
            });
            return _json({
              'access_token': 'access-b',
              'refresh_token': 'refresh-b',
              'expires_in': 900,
            });
          }
          expect(request.url.path, '/pass/revoke');
          expect(request.bodyFields['token'], 'refresh-b');
          revokeCount++;
          return http.Response('', 200);
        }),
      );
      addTearDown(api.close);
      await api.login(identifier: 'test', password: 'password');
      final tokens = await Future.wait([api.accessToken(), api.accessToken()]);
      expect(tokens, ['access-b', 'access-b']);
      expect(refreshCount, 1);
      expect(api.session.value?.userId, 'user-id');
      await api.logout();
      expect(revokeCount, 1);
      expect(api.session.value, isNull);
      expect(storage.values, isEmpty);
    },
  );

  test('expired refresh grants clear the local session', () async {
    final storage = _MemorySession();
    final api = PassApi(
      storage: storage,
      client: MockClient(
        (request) async => request.url.path.endsWith('/login')
            ? _json(_tokens(ttl: 1))
            : _json({'error': 'invalid_grant'}, 400),
      ),
    );
    addTearDown(api.close);
    await api.login(identifier: 'test', password: 'password');
    await expectLater(
      api.accessToken(),
      throwsA(
        isA<PassApiException>().having((e) => e.code, 'code', 'invalid_grant'),
      ),
    );
    expect(api.session.value, isNull);
    expect(storage.values, isEmpty);
  });

  test(
    'server errors preserve auth codes and API disallows foreign URL',
    () async {
      final api = PassApi(
        storage: _MemorySession(),
        client: MockClient(
          (_) async => _json({
            'error': 'totp_required',
            'message': 'Two-factor code required',
          }, 401),
        ),
      );
      addTearDown(api.close);
      await expectLater(
        api.login(identifier: 'test', password: 'password'),
        throwsA(
          isA<PassApiException>().having(
            (e) => e.code,
            'code',
            'totp_required',
          ),
        ),
      );
      await expectLater(
        api.request('POST', 'https://other.test/', authenticated: false),
        throwsArgumentError,
      );
      expect(
        () => PassApi(issuer: Uri.parse('http://other.test/pass')),
        throwsArgumentError,
      );
    },
  );
}

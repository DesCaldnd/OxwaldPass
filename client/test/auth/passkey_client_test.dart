import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/features/auth/passkey_client.dart';
import 'package:oxwald_pass/features/profile/passkey_panel.dart';
import 'package:passkeys/types.dart';

class _MemorySession implements SessionStorage {
  @override
  Future<String?> read(String issuer) async => null;
  @override
  Future<void> write(String issuer, String value) async {}
  @override
  Future<void> delete(String issuer) async {}
}

class _Authenticator implements PasskeyAuthenticatorInterface {
  bool authenticated = false;
  bool registered = false;
  Exception? registrationFailure;

  @override
  Future<AuthenticateResponseType> authenticate(
    AuthenticateRequestType request,
  ) async {
    authenticated = true;
    expect(request.relyingPartyId, 'oxwald.ru');
    expect(request.userVerification, 'required');
    return const AuthenticateResponseType(
      id: 'key',
      rawId: 'key',
      clientDataJSON: 'client-data',
      authenticatorData: 'auth-data',
      signature: 'signature',
      userHandle: '',
    );
  }

  @override
  Future<RegisterResponseType> register(RegisterRequestType request) async {
    registered = true;
    expect(request.relyingParty.id, 'oxwald.ru');
    if (registrationFailure case final error?) throw error;
    return const RegisterResponseType(
      id: 'new-key',
      rawId: 'new-key',
      clientDataJSON: 'client-data',
      attestationObject: 'attestation',
      transports: [],
    );
  }

  @override
  Future<void> signalAllAcceptedCredentials(
    SignalAllAcceptedCredentialsRequestType request,
  ) async {}

  @override
  Future<void> signalUnknownCredential(
    SignalUnknownCredentialRequestType request,
  ) async {}
}

const _tokens = <String, Object?>{
  'access_token': 'access-a',
  'refresh_token': 'refresh-a',
  'expires_in': 900,
  'session_id': 'session-id',
  'user': {'id': 'user-id', 'display_name': 'Test'},
};

http.Response _json(JsonObject value, [int status = 200]) =>
    http.Response.bytes(utf8.encode(jsonEncode(value)), status);

const _registrationOptions = <String, Object?>{
  'session_id': 'challenge-id',
  'publicKey': {
    'challenge': 'dummy-challenge',
    'rp': {'id': 'oxwald.ru', 'name': 'OxwaldPass'},
    'user': {'id': 'user-id', 'name': 'test', 'displayName': 'Test'},
    'pubKeyCredParams': [
      {'type': 'public-key', 'alg': -7},
    ],
  },
};

void main() {
  test(
    'passkey login publishes tokens only after the server verifies the assertion',
    () async {
      final authenticator = _Authenticator();
      final api = PassApi(
        storage: _MemorySession(),
        client: MockClient((request) async {
          final body = jsonDecode(request.body) as JsonObject;
          if (request.url.path.endsWith('/login/start')) {
            expect(body, {'identifier': 'test'});
            expect(authenticator.authenticated, isFalse);
            return _json({
              'session_id': 'challenge-id',
              'publicKey': {
                'challenge': 'dummy-challenge',
                'rpId': 'oxwald.ru',
                'userVerification': 'required',
              },
            });
          }
          expect(request.url.path, endsWith('/login/finish'));
          expect(authenticator.authenticated, isTrue);
          expect(body['session_id'], 'challenge-id');
          expect((body['credential'] as JsonObject)['type'], 'public-key');
          return _json(_tokens);
        }),
      );
      addTearDown(api.close);
      await PasskeyClient(api, authenticator: authenticator).signIn(' test ');
      expect(api.session.value?.userId, 'user-id');
    },
  );

  test(
    'passkey enrollment reauthenticates before asking the platform for a key',
    () async {
      final authenticator = _Authenticator();
      final api = PassApi(
        storage: _MemorySession(),
        client: MockClient((request) async {
          expect(request.headers['authorization'], 'Bearer access-a');
          final body = jsonDecode(request.body) as JsonObject;
          if (request.url.path.endsWith('/register/start')) {
            expect(authenticator.registered, isFalse);
            expect(body, {
              'password': 'current-password',
              'totp_code': '123456',
            });
            return _json(_registrationOptions);
          }
          expect(request.url.path, endsWith('/register/finish'));
          expect(body['session_id'], 'challenge-id');
          expect(body['name'], 'Test key');
          expect((body['credential'] as JsonObject)['id'], 'new-key');
          return _json({'registered': true}, 201);
        }),
      );
      addTearDown(api.close);
      await api.acceptTokens(_tokens);
      final added = await PasskeyClient(api, authenticator: authenticator)
          .register(
            password: 'current-password',
            totp: '123 456',
            name: 'Test key',
          );
      expect(added, isTrue);
      expect(authenticator.registered, isTrue);
    },
  );

  for (final (label, error, duplicate) in [
    (
      'Android duplicate',
      ExcludeCredentialsCanNotBeRegisteredException(),
      true,
    ),
    ('Windows duplicate', PlatformException(code: 'credential-excluded'), true),
    ('Android cancellation', PasskeyAuthCancelledException(), false),
    ('Windows cancellation', PlatformException(code: 'user-cancelled'), false),
  ]) {
    test('$label does not complete the registration ceremony', () async {
      final authenticator = _Authenticator()..registrationFailure = error;
      final api = PassApi(
        storage: _MemorySession(),
        client: MockClient((request) async {
          expect(request.url.path, endsWith('/register/start'));
          return _json(_registrationOptions);
        }),
      );
      addTearDown(api.close);
      await api.acceptTokens(_tokens);
      final registration = PasskeyClient(
        api,
        authenticator: authenticator,
      ).register(password: 'current-password');
      if (duplicate) {
        await expectLater(
          registration,
          throwsA(
            isA<PassApiException>().having(
              (error) => error.code,
              'code',
              'passkey_already_registered',
            ),
          ),
        );
      } else {
        expect(await registration, isFalse);
      }
    });
  }

  testWidgets('existing keys can be listed and revoked after confirmation', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(400, 800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    var listRequests = 0;
    var revoked = false;
    final api = PassApi(
      storage: _MemorySession(),
      client: MockClient((request) async {
        expect(request.headers['authorization'], 'Bearer access-a');
        if (request.method == 'GET') {
          expect(request.url.path, endsWith('/auth/passkeys'));
          listRequests++;
          if (listRequests == 1) return _json({}, 503);
          return _json({
            'passkeys': [
              if (!revoked)
                {
                  'id': 'record-id',
                  'name': 'Мой Android',
                  'created_at': '2025-01-02T03:04:05Z',
                  'last_used_at': '2025-01-03T03:04:05Z',
                },
            ],
          });
        }
        expect(request.method, 'DELETE');
        expect(request.url.path, endsWith('/auth/passkeys/record-id'));
        expect(jsonDecode(request.body), {
          'password': 'current-password',
          'totp_code': '123456',
        });
        expect(revoked, isFalse);
        revoked = true;
        return http.Response('', 204);
      }),
    );
    addTearDown(api.close);
    await api.acceptTokens(_tokens);
    await tester.pumpWidget(
      MaterialApp(
        theme: OxwaldTheme.dark(),
        home: Scaffold(body: EnrollmentTile(api: api, totpEnabled: true)),
      ),
    );
    await tester.tap(find.text('Ключи доступа'));
    await tester.pumpAndSettle();
    expect(find.text('Не удалось загрузить ключи доступа'), findsOneWidget);
    expect(find.text('Добавить ключ доступа'), findsOneWidget);
    await tester.tap(find.text('Повторить'));
    await tester.pumpAndSettle();
    expect(find.text('Мой Android'), findsOneWidget);
    expect(find.textContaining('Последний вход'), findsOneWidget);
    await tester.tap(find.text('Отозвать'));
    await tester.pumpAndSettle();
    final confirm = find.widgetWithText(OxwaldButton, 'Отозвать ключ доступа');
    expect(tester.widget<OxwaldButton>(confirm).onPressed, isNull);
    await tester.enterText(find.byType(TextField).first, 'current-password');
    await tester.enterText(find.byType(TextField).last, '123 456');
    await tester.pumpAndSettle();
    await tester.tap(confirm);
    await tester.pumpAndSettle();
    expect(revoked, isTrue);
    expect(listRequests, 3);
    expect(find.text('Ключей доступа пока нет.'), findsOneWidget);
    expect(find.text('Добавить ключ доступа'), findsOneWidget);
  });
}

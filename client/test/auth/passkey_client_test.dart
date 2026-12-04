import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/features/auth/passkey_client.dart';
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
    http.Response(jsonEncode(value), status);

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
            return _json({
              'session_id': 'challenge-id',
              'publicKey': {
                'challenge': 'dummy-challenge',
                'rp': {'id': 'oxwald.ru', 'name': 'OxwaldPass'},
                'user': {
                  'id': 'user-id',
                  'name': 'test',
                  'displayName': 'Test',
                },
                'pubKeyCredParams': [
                  {'type': 'public-key', 'alg': -7},
                ],
              },
            });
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
      await PasskeyClient(api, authenticator: authenticator).register(
        password: 'current-password',
        totp: '123 456',
        name: 'Test key',
      );
      expect(authenticator.registered, isTrue);
    },
  );
}

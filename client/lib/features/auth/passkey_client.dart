import 'dart:io';

import 'package:passkeys/authenticator.dart';
import 'package:passkeys/types.dart';

import '../../core/pass_api.dart';

class PasskeyClient {
  PasskeyClient(this.api, {PasskeyAuthenticatorInterface? authenticator})
    : _authenticator = authenticator ?? PasskeyAuthenticator();

  static bool get supported => Platform.isAndroid || Platform.isWindows;

  final PassApi api;
  final PasskeyAuthenticatorInterface _authenticator;

  Future<void> signIn(String rawIdentifier) async {
    final identifier = rawIdentifier.trim();
    if (identifier.isEmpty) {
      throw const PassApiException(
        400,
        'invalid_input',
        'Введите логин или email.',
      );
    }
    final start = await api.request(
      'POST',
      'auth/passkeys/login/start',
      body: {'identifier': identifier},
      authenticated: false,
    );
    final options = _options(start);
    final response = await _authenticator.authenticate(
      AuthenticateRequestType.fromJson(
        options.publicKey,
        preferImmediatelyAvailableCredentials: false,
      ),
    );
    final tokens = await api.request(
      'POST',
      'auth/passkeys/login/finish',
      body: {
        'session_id': options.sessionId,
        'identifier': identifier,
        'credential': response.toJson(),
      },
      authenticated: false,
    );
    await api.acceptTokens(tokens);
  }

  Future<void> register({
    required String password,
    String? totp,
    String? name,
  }) async {
    if (password.isEmpty) {
      throw const PassApiException(
        400,
        'invalid_input',
        'Введите текущий пароль.',
      );
    }
    final start = await api.request(
      'POST',
      'auth/passkeys/register/start',
      body: {
        'password': password,
        'totp_code': ?totp?.replaceAll(RegExp(r'\s+'), ''),
      },
    );
    final options = _options(start);
    final response = await _authenticator.register(
      RegisterRequestType.fromJson(options.publicKey),
    );
    await api.request(
      'POST',
      'auth/passkeys/register/finish',
      body: {
        'session_id': options.sessionId,
        'name': ?name?.trim(),
        'credential': response.toJson(),
      },
    );
  }

  ({String sessionId, JsonObject publicKey}) _options(JsonObject start) {
    final sessionId = start['session_id'];
    final publicKey = start['publicKey'];
    if (sessionId is! String || sessionId.isEmpty || publicKey is! JsonObject) {
      throw const FormatException('Invalid passkey ceremony');
    }
    return (sessionId: sessionId, publicKey: publicKey);
  }
}

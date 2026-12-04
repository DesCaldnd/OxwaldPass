import 'dart:io';

import 'package:flutter/services.dart';
import 'package:passkeys/authenticator.dart';
import 'package:passkeys/types.dart';

import '../../core/pass_api.dart';

class PasskeySummary {
  const PasskeySummary({
    required this.id,
    required this.name,
    required this.createdAt,
    required this.lastUsedAt,
  });

  factory PasskeySummary.fromJson(JsonObject json) {
    return switch (json) {
      {
        'id': final String id,
        'name': final String name,
        'created_at': final String createdAt,
      } =>
        PasskeySummary(
          id: id,
          name: name,
          createdAt: DateTime.parse(createdAt),
          lastUsedAt: switch (json['last_used_at']) {
            final String date => DateTime.parse(date),
            null => null,
            _ => throw const FormatException('Invalid passkey last use'),
          },
        ),
      _ => throw const FormatException('Invalid passkey summary'),
    };
  }

  final String id;
  final String name;
  final DateTime createdAt;
  final DateTime? lastUsedAt;
}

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

  Future<List<PasskeySummary>> list() async {
    final response = await api.request('GET', 'auth/passkeys');
    final keys = response['passkeys'];
    if (keys is! List) throw const FormatException('Invalid passkey list');
    return [
      for (final key in keys)
        if (key is JsonObject)
          PasskeySummary.fromJson(key)
        else
          throw const FormatException('Invalid passkey summary'),
    ];
  }

  Future<void> revoke({
    required String id,
    required String password,
    String? totp,
  }) async {
    await api.request(
      'DELETE',
      'auth/passkeys/${Uri.encodeComponent(id)}',
      body: _reauthentication(password, totp),
    );
  }

  /// Returns false if the user dismisses the platform authenticator.
  Future<bool> register({
    required String password,
    String? totp,
    String? name,
  }) async {
    final start = await api.request(
      'POST',
      'auth/passkeys/register/start',
      body: _reauthentication(password, totp),
    );
    final options = _options(start);
    final RegisterResponseType response;
    try {
      response = await _authenticator.register(
        RegisterRequestType.fromJson(options.publicKey),
      );
    } on PasskeyAuthCancelledException {
      return false;
    } on ExcludeCredentialsCanNotBeRegisteredException {
      throw _duplicate;
    } on PlatformException catch (error) {
      if (error.code == 'user-cancelled') return false;
      if (error.code == 'credential-excluded') throw _duplicate;
      rethrow;
    }
    await api.request(
      'POST',
      'auth/passkeys/register/finish',
      body: {
        'session_id': options.sessionId,
        'name': ?name?.trim(),
        'credential': response.toJson(),
      },
    );
    return true;
  }

  static const _duplicate = PassApiException(
    409,
    'passkey_already_registered',
    'В этом менеджере ключей уже есть ключ доступа к аккаунту. '
        'Для нового ключа выберите другой менеджер или устройство.',
  );

  JsonObject _reauthentication(String password, String? totp) {
    if (password.isEmpty) {
      throw const PassApiException(
        400,
        'invalid_input',
        'Введите текущий пароль.',
      );
    }
    return {
      'password': password,
      'totp_code': ?totp?.replaceAll(RegExp(r'\s+'), ''),
    };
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

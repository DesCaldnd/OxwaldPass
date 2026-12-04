import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:grpc/grpc.dart';
import 'package:http/http.dart' as http;

typedef JsonObject = Map<String, Object?>;

class PassApiException implements Exception {
  const PassApiException(this.statusCode, this.code, this.message);

  final int statusCode;
  final String code;
  final String message;

  @override
  String toString() => message;
}

class PassSession {
  const PassSession({
    required this.accessToken,
    required this.refreshToken,
    required this.expiresAt,
    required this.sessionId,
    required this.user,
  });

  final String accessToken;
  final String refreshToken;
  final DateTime expiresAt;
  final String sessionId;
  final JsonObject user;

  String get userId => user['id'] as String? ?? '';
  String get username => user['username'] as String? ?? '';
  String get displayName =>
      user['display_name'] as String? ?? user['username'] as String? ?? '';
  String get email => user['email'] as String? ?? '';
  bool get isOwner => user['is_owner'] == true;

  factory PassSession.fromJson(JsonObject json) => PassSession(
    accessToken: json['access_token'] as String,
    refreshToken: json['refresh_token'] as String,
    expiresAt: DateTime.parse(json['expires_at'] as String),
    sessionId: json['session_id'] as String,
    user: Map.unmodifiable(json['user'] as JsonObject),
  );

  JsonObject toJson() => {
    'access_token': accessToken,
    'refresh_token': refreshToken,
    'expires_at': expiresAt.toIso8601String(),
    'session_id': sessionId,
    'user': user,
  };
}

abstract interface class SessionStorage {
  Future<String?> read(String issuer);
  Future<void> write(String issuer, String value);
  Future<void> delete(String issuer);
}

class SecureSessionStorage implements SessionStorage {
  const SecureSessionStorage();

  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    // macOS builds without an Apple team use the login Keychain.
    mOptions: MacOsOptions(useDataProtectionKeyChain: false),
  );

  String _key(String issuer) => 'ru.oxwald.pass.session:$issuer';

  @override
  Future<String?> read(String issuer) => _storage.read(key: _key(issuer));

  @override
  Future<void> write(String issuer, String value) =>
      _storage.write(key: _key(issuer), value: value);

  @override
  Future<void> delete(String issuer) => _storage.delete(key: _key(issuer));
}

class PassApi {
  PassApi({Uri? issuer, http.Client? client, SessionStorage? storage})
    : issuer = _validateIssuer(
        issuer ??
            Uri.parse(
              const String.fromEnvironment(
                'OXWALD_ISSUER',
                defaultValue: 'https://oxwald.ru/pass',
              ),
            ),
      ),
      _client = client ?? http.Client(),
      _storage = storage ?? const SecureSessionStorage();

  final Uri issuer;
  final http.Client _client;
  final SessionStorage _storage;
  final session = ValueNotifier<PassSession?>(null);
  Future<void> _mutations = Future.value();
  bool _closed = false;

  late final ClientChannel _grpcChannel = ClientChannel(
    issuer.host,
    port: issuer.port,
    options: ChannelOptions(
      credentials: issuer.scheme == 'https'
          ? const ChannelCredentials.secure()
          : const ChannelCredentials.insecure(),
    ),
  );

  ClientChannel get grpcChannel => _grpcChannel;

  CallOptions get grpcOptions => CallOptions(
    providers: [
      (metadata, _) async {
        metadata['authorization'] = 'Bearer ${await accessToken()}';
      },
    ],
  );

  static Uri _validateIssuer(Uri uri) {
    const loopback = {'127.0.0.1', '::1', 'localhost'};
    if (uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.scheme != 'https' &&
            !(uri.scheme == 'http' && loopback.contains(uri.host)))) {
      throw ArgumentError('The issuer must use HTTPS or a loopback address.');
    }
    return uri.replace(path: uri.path.replaceFirst(RegExp(r'/+$'), ''));
  }

  Future<T> _mutate<T>(Future<T> Function() action) {
    final mutation = _mutations.then((_) => action());
    _mutations = mutation.then((_) {}, onError: (Object _, StackTrace _) {});
    return mutation;
  }

  Future<void> restore() => _mutate(() async {
    final stored = await _storage.read(issuer.toString());
    if (stored == null) return;
    try {
      _publish(PassSession.fromJson(jsonDecode(stored) as JsonObject));
    } on FormatException {
      await _storage.delete(issuer.toString());
    } on TypeError {
      await _storage.delete(issuer.toString());
    }
  });

  Future<void> login({
    required String identifier,
    required String password,
    String? totpCode,
  }) => _mutate(() async {
    final tokens = await request(
      'POST',
      'auth/login',
      body: {
        'identifier': identifier,
        'password': password,
        'totp_code': ?totpCode,
      },
      authenticated: false,
    );
    await _saveTokens(tokens);
  });

  Future<void> acceptTokens(JsonObject tokens) => _mutate(() async {
    await _saveTokens(tokens);
  });

  Future<String> register({
    required String username,
    required String email,
    required String password,
    String? displayName,
    String? inviteCode,
    String? note,
  }) => _mutate(() async {
    final registration = await request(
      'POST',
      'auth/register',
      body: {
        'username': username,
        'email': email,
        'password': password,
        'display_name': ?displayName,
        'invite_code': ?inviteCode,
        'note': ?note,
      },
      authenticated: false,
    );
    final tokens = registration['tokens'];
    if (tokens is JsonObject) await _saveTokens(tokens);
    final status = registration['status'];
    if (status is! String || status.isEmpty) throw _invalidResponse;
    return status;
  });

  Future<void> logout() => _mutate(() async {
    final previous = session.value;
    await _storage.delete(issuer.toString());
    _publish(null);
    if (previous != null) {
      await _postForm('/revoke', {
        'token': previous.refreshToken,
        'token_type_hint': 'refresh_token',
      });
    }
  });

  Future<void> updateLocalProfile(JsonObject fields) => _mutate(() async {
    final current = session.value;
    if (current == null) return;
    final changes = <String, Object?>{};
    if (fields['display_name'] case final String name) {
      changes['display_name'] = name;
    }
    if (fields['email'] case final String email) {
      changes['email'] = email;
    }
    if (fields['totp_enabled'] case final bool enabled) {
      changes['totp_enabled'] = enabled;
    }
    if (changes.isEmpty) return;
    final updated = PassSession(
      accessToken: current.accessToken,
      refreshToken: current.refreshToken,
      expiresAt: current.expiresAt,
      sessionId: current.sessionId,
      user: Map.unmodifiable({...current.user, ...changes}),
    );
    await _storage.write(issuer.toString(), jsonEncode(updated.toJson()));
    _publish(updated);
  });

  Future<String> accessToken() {
    final current = session.value;
    if (current != null && !_expiresSoon(current)) {
      return SynchronousFuture(current.accessToken);
    }
    return _mutate(() async {
      final current = session.value;
      if (current == null) {
        throw const PassApiException(401, 'unauthorized', 'Требуется вход.');
      }
      if (!_expiresSoon(current)) return current.accessToken;
      try {
        final tokens = await _postForm('/token', {
          'grant_type': 'refresh_token',
          'refresh_token': current.refreshToken,
        });
        return (await _saveTokens(tokens, previous: current)).accessToken;
      } on PassApiException catch (error) {
        if (error.code == 'invalid_grant') {
          await _storage.delete(issuer.toString());
          _publish(null);
        }
        rethrow;
      }
    });
  }

  bool _expiresSoon(PassSession current) => !DateTime.now()
      .toUtc()
      .add(const Duration(seconds: 30))
      .isBefore(current.expiresAt);

  Future<PassSession> _saveTokens(
    JsonObject tokens, {
    PassSession? previous,
  }) async {
    final access = tokens['access_token'];
    final refresh = tokens['refresh_token'];
    final ttl = tokens['expires_in'];
    final id = tokens['session_id'] ?? previous?.sessionId;
    final user = tokens['user'] ?? previous?.user;
    if (access is! String ||
        access.isEmpty ||
        refresh is! String ||
        refresh.isEmpty ||
        ttl is! int ||
        ttl <= 0 ||
        id is! String ||
        user is! JsonObject) {
      throw _invalidResponse;
    }
    final value = PassSession(
      accessToken: access,
      refreshToken: refresh,
      expiresAt: DateTime.now().toUtc().add(Duration(seconds: ttl)),
      sessionId: id,
      user: Map.unmodifiable(user),
    );
    if (previous != null) _publish(value);
    await _storage.write(issuer.toString(), jsonEncode(value.toJson()));
    if (previous == null) _publish(value);
    return value;
  }

  void _publish(PassSession? value) {
    if (!_closed) session.value = value;
  }

  Future<JsonObject> request(
    String method,
    String path, {
    JsonObject? body,
    bool authenticated = true,
  }) async {
    final relative = Uri.parse(path);
    if (relative.hasScheme ||
        relative.hasAuthority ||
        relative.hasFragment ||
        relative.pathSegments.any((part) => part == '..' || part == '.')) {
      throw ArgumentError.value(path, 'path', 'Expected a relative API path.');
    }
    final url = issuer.replace(
      pathSegments: [
        ...issuer.pathSegments,
        'api',
        'v1',
        ...relative.pathSegments,
      ],
      query: relative.hasQuery ? relative.query : null,
    );
    final request = http.Request(method, url);
    if (authenticated) {
      request.headers['authorization'] = 'Bearer ${await accessToken()}';
    }
    if (body != null) {
      request.headers['content-type'] = 'application/json';
      request.body = jsonEncode(body);
    }
    return _send(request);
  }

  Future<JsonObject> _postForm(String path, Map<String, String> fields) =>
      _send(
        http.Request('POST', issuer.replace(path: '${issuer.path}$path'))
          ..bodyFields = fields,
      );

  static const _invalidResponse = PassApiException(
    502,
    'invalid_response',
    'Сервер вернул неожиданный ответ.',
  );

  Future<JsonObject> _send(http.Request request) async {
    request.followRedirects = false;
    request.headers['accept'] = 'application/json';
    final response = await _client
        .send(request)
        .then(http.Response.fromStream)
        .timeout(const Duration(seconds: 20));
    final successful = response.statusCode >= 200 && response.statusCode < 300;
    if (response.bodyBytes.isEmpty && successful) return {};
    JsonObject? json;
    try {
      final decoded = jsonDecode(utf8.decode(response.bodyBytes));
      if (decoded is JsonObject) json = decoded;
    } on FormatException {
      if (successful) throw _invalidResponse;
    }
    if (!successful) {
      final code = json?['error'];
      final message = json?['message'] ?? json?['error_description'];
      throw PassApiException(
        response.statusCode,
        code is String ? code : 'http_error',
        message is String
            ? message
            : 'Ошибка сервера (${response.statusCode}).',
      );
    }
    return json ?? (throw _invalidResponse);
  }

  void close() {
    _closed = true;
    _client.close();
    unawaited(_grpcChannel.shutdown());
    session.dispose();
  }
}

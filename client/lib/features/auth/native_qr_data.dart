import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:oxwald_auth/oxwald_auth.dart' as auth;
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import '../../core/pass_api.dart';

class NativeQrScan {
  const NativeQrScan(this.id, this.token);

  static final _idPattern = RegExp(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
  );
  static final _tokenPattern = RegExp(r'^[A-Za-z0-9_-]{43}$');

  final String id;
  final String token;

  static NativeQrScan? parse(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null ||
        uri.scheme != 'oxwald-pass' ||
        uri.host != 'qr-login' ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort ||
        uri.path.isNotEmpty ||
        uri.hasFragment) {
      return null;
    }
    final Map<String, List<String>> args;
    try {
      args = uri.queryParametersAll;
    } on FormatException {
      return null;
    }
    final id = args['id'];
    final token = args['token'];
    if (args.length != 2 || id?.length != 1 || token?.length != 1) return null;
    if (!_idPattern.hasMatch(id!.single) ||
        !_tokenPattern.hasMatch(token!.single)) {
      return null;
    }
    return NativeQrScan(id.single, token.single);
  }

  Uri get uri => Uri(
    scheme: 'oxwald-pass',
    host: 'qr-login',
    queryParameters: {'id': id, 'token': token},
  );

  JsonObject toJson() => {'id': id, 'scan_token': token};

  List<int> approvalMessage(int number, bool approve) =>
      utf8.encode('oxwald-native-qr:v1:$id:$token:$number:$approve');
}

class NativeQrRequest {
  const NativeQrRequest(this.scan, this.number, this.verifier, this.expiresAt);

  final NativeQrScan scan;
  final int number;
  final String verifier;
  final DateTime expiresAt;
}

class NativeQrDetails {
  const NativeQrDetails(this.deviceName, this.choices);

  final String deviceName;
  final List<int> choices;
}

class NativeQrClient {
  NativeQrClient(this.api);

  final PassApi api;

  Future<NativeQrRequest> start() async {
    final random = Random.secure();
    final verifier = _rawBase64(List.generate(32, (_) => random.nextInt(256)));
    final challenge = _rawBase64(sha256.convert(ascii.encode(verifier)).bytes);
    final data = await api.request(
      'POST',
      'auth/qr/start',
      authenticated: false,
      body: {'challenge': challenge, 'device_name': _platformName},
    );
    return NativeQrRequest(
      NativeQrScan(data['id'] as String, data['scan_token'] as String),
      data['expected_number'] as int,
      verifier,
      DateTime.parse(data['expires_at'] as String),
    );
  }

  Future<({String state, JsonObject? tokens})> poll(
    NativeQrRequest request,
  ) async {
    final data = await api.request(
      'POST',
      'auth/qr/poll',
      authenticated: false,
      body: {'id': request.scan.id, 'verifier': request.verifier},
    );
    return (
      state: data['state'] as String,
      tokens: data['tokens'] as JsonObject?,
    );
  }

  Future<NativeQrDetails> inspect(NativeQrScan scan) async {
    final data = await api.request(
      'POST',
      'auth/qr/inspect',
      body: scan.toJson(),
    );
    return NativeQrDetails(
      data['device_name'] as String,
      List<int>.from(data['choices'] as List<Object?>),
    );
  }

  Future<bool> decide(NativeQrScan scan, int number, bool approve) async {
    final session = api.session.value;
    if (session == null) throw StateError('Sign-in is required.');
    final namespace = 'ru.oxwald.pass.qr:${api.issuer}:${session.userId}';
    const storage = _QrKeyStorage();
    final keys = auth.DeviceKeyManager(storage: storage, keyPrefix: namespace);
    final idKey = '$namespace.server-device-id';
    final storedId = await storage.read(idKey);
    final id = storedId ?? await _register(keys);
    if (storedId == null) await storage.write(idKey, id);
    final signature = await keys.sign(scan.approvalMessage(number, approve));
    if (api.session.value?.userId != session.userId) {
      throw StateError('The signed-in account changed.');
    }
    final data = await api.request(
      'POST',
      'auth/qr/approve',
      body: {
        ...scan.toJson(),
        'device_id': id,
        'number': number,
        'approve': approve,
        'signature': base64Encode(signature),
      },
    );
    return data['state'] == 'approved';
  }

  Future<String> _register(auth.DeviceKeyManager keys) async {
    final client = proto.DevicesServiceClient(api.grpcChannel);
    final platform = switch (Platform.operatingSystem) {
      'android' => proto.DevicePlatform.DEVICE_PLATFORM_ANDROID,
      'windows' => proto.DevicePlatform.DEVICE_PLATFORM_WINDOWS,
      'linux' => proto.DevicePlatform.DEVICE_PLATFORM_LINUX,
      _ => proto.DevicePlatform.DEVICE_PLATFORM_UNSPECIFIED,
    };
    final reply = await client.registerDevice(
      proto.RegisterDeviceRequest(
        name: _platformName,
        platform: platform,
        ed25519Pub: await keys.getPublicKeyBytes(),
      ),
      options: api.grpcOptions,
    );
    if (reply.device.deviceId.isEmpty) {
      throw StateError('Device enrollment failed.');
    }
    return reply.device.deviceId;
  }

  String get _platformName => switch (Platform.operatingSystem) {
    'android' => 'OxwaldPass для Android',
    'windows' => 'OxwaldPass для Windows',
    'linux' => 'OxwaldPass для Linux',
    _ => 'OxwaldPass',
  };
}

String _rawBase64(List<int> bytes) =>
    base64UrlEncode(bytes).replaceAll('=', '');

class _QrKeyStorage implements auth.SecureStorage {
  const _QrKeyStorage();

  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );

  @override
  Future<String?> read(String key) => _storage.read(key: key);

  @override
  Future<void> write(String key, String value) =>
      _storage.write(key: key, value: value);

  @override
  Future<void> delete(String key) => _storage.delete(key: key);

  @override
  Future<void> deleteAll() =>
      throw UnsupportedError('QR storage deletes keys by name.');
}

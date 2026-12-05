import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import '../../core/device_registration.dart';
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

class NativeDeviceQrScan {
  const NativeDeviceQrScan(this.userCode);

  final String userCode;

  static NativeDeviceQrScan? parse(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host != 'oxwald.ru' ||
        uri.path != '/pass/device' ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort ||
        uri.hasFragment) {
      return null;
    }
    final Map<String, List<String>> args;
    try {
      args = uri.queryParametersAll;
    } on FormatException {
      return null;
    }
    final codes = args['user_code'];
    if (args.length != 1 || codes?.length != 1) return null;
    final code = codes!.single;
    return RegExp(r'^[A-Z0-9]{4}-[A-Z0-9]{4}$').hasMatch(code)
        ? NativeDeviceQrScan(code)
        : null;
  }
}

class NativeDeviceQrDetails {
  const NativeDeviceQrDetails({
    required this.userCode,
    required this.clientId,
    required this.appName,
    required this.proofChallenge,
    required this.scopes,
  });

  final String userCode;
  final String clientId;
  final String appName;
  final String proofChallenge;
  final List<String> scopes;

  List<int> approvalMessage(String sessionId, bool approve) => utf8.encode(
    'oxwald-native-device-qr-v1\n$sessionId\n$clientId\n$userCode\n$proofChallenge\n$approve',
  );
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
      body: {
        'challenge': challenge,
        'device_name': DeviceRegistration.platformName,
      },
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

  Future<NativeDeviceQrDetails> inspectDevice(NativeDeviceQrScan scan) async {
    final data = await api.request(
      'POST',
      'auth/device/qr/inspect',
      body: {'user_code': scan.userCode},
    );
    final client = data['client_id'];
    final name = data['app_name'];
    final proof = data['proof_challenge'];
    if (data['user_code'] != scan.userCode ||
        client is! String ||
        !RegExp(r'^[a-z][a-z0-9]*(\.[a-z][a-z0-9_-]*)+$').hasMatch(client) ||
        name is! String ||
        name.isEmpty ||
        proof is! String ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(proof)) {
      throw const FormatException('Invalid device authorization details');
    }
    final scopes = data['scopes'];
    return NativeDeviceQrDetails(
      userCode: scan.userCode,
      clientId: client,
      appName: name,
      proofChallenge: proof,
      scopes: scopes is List
          ? scopes
                .whereType<JsonObject>()
                .map((scope) => scope['label'])
                .whereType<String>()
                .toList(growable: false)
          : const [],
    );
  }

  Future<bool> decideDevice(NativeDeviceQrDetails details, bool approve) async {
    final session = api.session.value;
    if (session == null) throw StateError('Sign-in is required.');
    final device = DeviceRegistration.of(api);
    final id = await device.ensureRegistered();
    final signature = await device.sign(
      session.userId,
      details.approvalMessage(session.sessionId, approve),
    );
    if (api.session.value?.sessionId != session.sessionId) {
      throw StateError('The signed-in account changed.');
    }
    final response = await api.request(
      'POST',
      'auth/device/qr/approve',
      body: {
        'user_code': details.userCode,
        'client_id': details.clientId,
        'proof_challenge': details.proofChallenge,
        'device_id': id,
        'approve': approve,
        'signature': base64Encode(signature),
      },
    );
    return response['state'] == 'approved';
  }

  Future<bool> decide(NativeQrScan scan, int number, bool approve) async {
    final session = api.session.value;
    if (session == null) throw StateError('Sign-in is required.');
    final device = DeviceRegistration.of(api);
    final id = await device.ensureRegistered();
    final signature = await device.sign(
      session.userId,
      scan.approvalMessage(number, approve),
    );
    if (api.session.value?.sessionId != session.sessionId) {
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
}

String _rawBase64(List<int> bytes) =>
    base64UrlEncode(bytes).replaceAll('=', '');

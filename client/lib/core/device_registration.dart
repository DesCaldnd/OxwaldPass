import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:grpc/grpc.dart';
import 'package:oxwald_auth/oxwald_auth.dart' as auth;
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import 'pass_api.dart';

class DeviceRegistration {
  DeviceRegistration._(this._api);

  static final _registrations = Expando<DeviceRegistration>();

  static DeviceRegistration of(PassApi api) =>
      _registrations[api] ??= DeviceRegistration._(api);

  static String get platformName => switch (Platform.operatingSystem) {
    'android' => 'OxwaldPass для Android',
    'windows' => 'OxwaldPass для Windows',
    'linux' => 'OxwaldPass для Linux',
    'macos' => 'OxwaldPass для macOS',
    _ => 'OxwaldPass',
  };

  final PassApi _api;
  final _pending = <String, Future<String>>{};
  String? _registeredSession;
  String? _registeredDevice;

  String? get currentDeviceId =>
      _registeredSession == _api.session.value?.sessionId
      ? _registeredDevice
      : null;

  auth.DeviceKeyManager _keys(String userId) => auth.DeviceKeyManager(
    storage: const _DeviceKeyStorage(),
    keyPrefix: 'ru.oxwald.pass.qr:${_api.issuer}:$userId',
  );

  Future<String> ensureRegistered() async {
    final session = _api.session.value;
    if (session == null) throw StateError('Sign-in is required.');
    if (_registeredSession == session.sessionId) return _registeredDevice!;

    return _pending
        .putIfAbsent(session.userId, () async {
          try {
            return await _register(session);
          } finally {
            _pending.remove(session.userId);
          }
        })
        .then((id) {
          if (_api.session.value?.sessionId != session.sessionId ||
              _registeredSession != session.sessionId) {
            throw StateError('The signed-in session changed.');
          }
          return id;
        });
  }

  Future<List<int>> sign(String userId, List<int> message) =>
      _keys(userId).sign(message);

  Future<String> _register(PassSession session) async {
    final publicKey = await _keys(session.userId).getPublicKeyBytes();
    final token = await _api.accessToken();
    _checkSession(session);
    final options = CallOptions(
      metadata: {'authorization': 'Bearer $token'},
      timeout: const Duration(seconds: 10),
    );
    final devices = proto.DevicesServiceClient(_api.grpcChannel);
    final existing = await devices.listMyDevices(
      proto.ListMyDevicesRequest(includeRevoked: true),
      options: options,
    );
    _checkSession(session);
    final matches = existing.devices.where(
      (device) => listEquals(device.ed25519Pub, publicKey),
    );
    final device =
        matches.where((device) => !device.hasRevokedAt()).firstOrNull ??
        matches.firstOrNull ??
        (await devices.registerDevice(
          proto.RegisterDeviceRequest(
            name: platformName,
            platform: switch (Platform.operatingSystem) {
              'android' => proto.DevicePlatform.DEVICE_PLATFORM_ANDROID,
              'windows' => proto.DevicePlatform.DEVICE_PLATFORM_WINDOWS,
              'linux' => proto.DevicePlatform.DEVICE_PLATFORM_LINUX,
              'macos' => proto.DevicePlatform.DEVICE_PLATFORM_MACOS,
              _ => proto.DevicePlatform.DEVICE_PLATFORM_UNSPECIFIED,
            },
            ed25519Pub: publicKey,
          ),
          options: options,
        )).device;
    if (device.deviceId.isEmpty) throw StateError('Device enrollment failed.');
    _checkSession(session);
    if (!device.hasRevokedAt()) {
      try {
        await _api.request(
          'PUT',
          'sessions/current/device',
          body: {'device_id': device.deviceId},
        );
      } on PassApiException catch (error) {
        if (error.statusCode != 404) rethrow;
        // Older servers register devices but cannot attach an existing session.
      }
    }
    _checkSession(session);
    _registeredDevice = device.deviceId;
    _registeredSession = session.sessionId;
    return device.deviceId;
  }

  void _checkSession(PassSession session) {
    if (_api.session.value?.sessionId != session.sessionId) {
      throw StateError('The signed-in session changed.');
    }
  }
}

class _DeviceKeyStorage implements auth.SecureStorage {
  const _DeviceKeyStorage();

  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    // macOS builds without an Apple team use the login Keychain.
    mOptions: MacOsOptions(useDataProtectionKeyChain: false),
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
      throw UnsupportedError('Device storage only deletes named keys.');
}

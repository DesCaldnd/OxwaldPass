import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../device_registration.dart';
import '../pass_api.dart';

enum ReleasePushState {
  off,
  waiting,
  on,
  failed;

  bool get enabled => this != off;
}

class ReleasePush {
  ReleasePush(
    this._api, {
    MethodChannel channel = const MethodChannel('ru.oxwald.pass/release_push'),
  }) : _channel = channel;

  static bool get supported =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

  final PassApi _api;
  final MethodChannel _channel;
  final state = ValueNotifier(ReleasePushState.off);
  Future<void> _tail = Future.value();
  (String, String, String?, String?)? _published;
  bool _disposed = false;

  Future<void> sync() => _serialize(() async {
    final sessionId = _api.session.value?.sessionId;
    try {
      await _syncSession(sessionId);
    } catch (_) {
      if (_api.session.value?.sessionId == sessionId && state.value.enabled) {
        _setState(ReleasePushState.failed);
      }
    }
  });

  Future<String?> setEnabled(bool enabled) async {
    String? error;
    await _serialize(() async {
      final sessionId = _api.session.value?.sessionId;
      if (sessionId == null) return;
      try {
        await _syncSession(sessionId, publish: false);
        if (_api.session.value?.sessionId != sessionId) return;
        final status = await _channel.invokeMethod<String>(
          enabled ? 'enable' : 'disable',
        );
        error = switch (status) {
          'permission_denied' =>
            'Разрешите уведомления OxwaldPass в настройках Android.',
          'no_distributor' => 'Установите ntfy и включите в нём UnifiedPush.',
          'unavailable' => 'Не удалось настроить push об обновлениях.',
          _ => null,
        };
        await _syncSession(sessionId);
      } on PassApiException catch (failure) {
        error = failure.statusCode == 422 || failure.statusCode == 400
            ? 'В ntfy укажите сервер https://oxwald.ru/ntfy для UnifiedPush.'
            : 'Не удалось настроить push об обновлениях.';
        if (_api.session.value?.sessionId == sessionId && state.value.enabled) {
          _setState(ReleasePushState.failed);
        }
      } catch (_) {
        error = 'Не удалось настроить push об обновлениях.';
      }
    });
    return error;
  }

  void dispose() {
    _disposed = true;
    state.dispose();
  }

  void _setState(ReleasePushState value) {
    if (!_disposed) state.value = value;
  }

  Future<void> _serialize(Future<void> Function() action) {
    final next = _tail.then((_) async {
      if (!_disposed) await action();
    });
    _tail = next;
    return next;
  }

  Future<void> _syncSession(String? sessionId, {bool publish = true}) async {
    final snapshot = await _channel.invokeMapMethod<String, Object?>(
      'syncSession',
      {'sessionId': sessionId},
    );
    if (_disposed || _api.session.value?.sessionId != sessionId) return;
    if (sessionId == null) {
      _published = null;
      _setState(ReleasePushState.off);
      return;
    }
    final enabled = snapshot?['enabled'] == true;
    final endpoint = snapshot?['endpoint'] as String? ?? '';
    final p256dh = snapshot?['p256dh'] as String?;
    final auth = snapshot?['auth'] as String?;
    final binding = (sessionId, endpoint, p256dh, auth);
    final connected = enabled && endpoint.isNotEmpty && _published == binding;
    _setState(
      !enabled
          ? ReleasePushState.off
          : connected
          ? ReleasePushState.on
          : snapshot?['failed'] == true
          ? ReleasePushState.failed
          : ReleasePushState.waiting,
    );
    final clearRequired = snapshot?['clearRequired'] == true;
    if (!publish || _published == binding || (!enabled && !clearRequired)) {
      return;
    }

    await DeviceRegistration.of(_api).ensureRegistered();
    if (_disposed || _api.session.value?.sessionId != sessionId) return;
    await _api.request(
      'PUT',
      'sessions/current/device/push',
      body: {
        'endpoint': endpoint,
        if (endpoint.isNotEmpty) ...{'p256dh': p256dh, 'auth': auth},
      },
    );
    if (_disposed || _api.session.value?.sessionId != sessionId) return;
    _published = binding;
    if (clearRequired && endpoint.isEmpty) {
      await _channel.invokeMethod<void>('confirmCleared', {
        'sessionId': sessionId,
      });
    }
    if (enabled && endpoint.isNotEmpty) _setState(ReleasePushState.on);
  }
}

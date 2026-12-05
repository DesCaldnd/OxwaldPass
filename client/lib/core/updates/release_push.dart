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
  (String, String)? _published;
  bool _disposed = false;

  Future<void> sync() => _serialize(() async {
    final sessionId = _api.session.value?.sessionId;
    try {
      await _syncSession(sessionId);
    } catch (_) {
      _markFailed(sessionId);
    }
  });

  Future<String?> setEnabled(bool enabled) async {
    String? error;
    await _serialize(() async {
      final sessionId = _api.session.value?.sessionId;
      if (sessionId == null) return;
      try {
        await _syncSession(sessionId, publish: false);
        if (!_isCurrent(sessionId)) return;
        final status = await _channel.invokeMethod<String>(
          enabled ? 'enable' : 'disable',
          {'sessionId': sessionId},
        );
        error = switch (status) {
          'permission_denied' =>
            'Разрешите уведомления OxwaldPass в настройках Android.',
          'unconfigured' => 'В этой сборке push-уведомления не настроены.',
          'unavailable' => 'Не удалось настроить push об обновлениях.',
          _ => null,
        };
        await _syncSession(sessionId);
      } on PassApiException catch (failure) {
        error = failure.statusCode == 503
            ? 'Сервис доставки уведомлений пока недоступен.'
            : 'Не удалось настроить push об обновлениях.';
        _markFailed(sessionId);
      } catch (_) {
        error = 'Не удалось настроить push об обновлениях.';
        _markFailed(sessionId);
      }
    });
    return error;
  }

  void dispose() {
    _disposed = true;
    state.dispose();
  }

  bool _isCurrent(String? sessionId) =>
      !_disposed && _api.session.value?.sessionId == sessionId;

  void _markFailed(String? sessionId) {
    if (_isCurrent(sessionId) && state.value.enabled) {
      state.value = ReleasePushState.failed;
    }
  }

  Future<void> _serialize(Future<void> Function() action) {
    final next = _tail.then((_) async {
      if (!_disposed) await action();
    });
    _tail = next;
    return next;
  }

  Future<void> _syncSession(String? sessionId, {bool publish = true}) async {
    if (!_isCurrent(sessionId)) return;
    final snapshot = await _channel.invokeMapMethod<String, Object?>(
      'syncSession',
      {'sessionId': sessionId},
    );
    if (!_isCurrent(sessionId)) return;
    if (sessionId == null) {
      _published = null;
      state.value = ReleasePushState.off;
      return;
    }
    final enabled = snapshot?['enabled'] == true;
    final token = snapshot?['token'] as String? ?? '';
    final binding = (sessionId, token);
    final connected = enabled && token.isNotEmpty && _published == binding;
    state.value = !enabled
        ? ReleasePushState.off
        : connected
        ? ReleasePushState.on
        : snapshot?['failed'] == true
        ? ReleasePushState.failed
        : ReleasePushState.waiting;
    final clearRequired = snapshot?['clearRequired'] == true;
    if (!publish ||
        _published == binding ||
        (token.isEmpty && !clearRequired)) {
      return;
    }

    await DeviceRegistration.of(_api).ensureRegistered();
    if (!_isCurrent(sessionId)) return;
    await _api.request(
      'PUT',
      'sessions/current/device/push',
      body: {'token': token},
    );
    if (!_isCurrent(sessionId)) return;
    _published = binding;
    if (clearRequired && token.isEmpty) {
      await _channel.invokeMethod<void>('confirmCleared', {
        'sessionId': sessionId,
      });
    }
    if (_isCurrent(sessionId) && enabled && token.isNotEmpty) {
      state.value = ReleasePushState.on;
    }
  }
}

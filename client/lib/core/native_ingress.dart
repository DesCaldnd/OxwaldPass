import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

sealed class NativeEvent {
  const NativeEvent();
}

class NativeOpenUpdates extends NativeEvent {
  const NativeOpenUpdates();
}

class NativeReleasePushChanged extends NativeEvent {
  const NativeReleasePushChanged();
}

class NativeLink extends NativeEvent {
  const NativeLink(this.uri);

  final Uri uri;
}

class NativeShare extends NativeEvent {
  const NativeShare(this.mimeType, this.text, this.uris);

  final String? mimeType;
  final String? text;
  final List<Uri> uris;
}

class NativeSso extends NativeEvent {
  const NativeSso({
    required this.id,
    required this.clientId,
    required this.codeChallenge,
    required this.scopes,
    required this.state,
    required this.redirectUri,
    this.nonce,
  });

  final int? id;
  final String clientId;
  final String codeChallenge;
  final List<String> scopes;
  final String state;
  final String redirectUri;
  final String? nonce;

  static NativeSso? parse(
    Map<Object?, Object?> payload, {
    int? id,
    String? redirectUri,
  }) {
    final clientId = payload['client_id'];
    final challenge = payload['code_challenge'];
    final method = payload['code_challenge_method'] ?? 'S256';
    final state = payload['state'];
    final scopes = payload['scopes'] ?? const [];
    final nonce = payload['nonce'];
    if (clientId is! String ||
        clientId.isEmpty ||
        clientId.length > 255 ||
        challenge is! String ||
        !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(challenge) ||
        state is! String ||
        state.isEmpty ||
        state.length > 1024 ||
        method != 'S256' ||
        scopes is! List ||
        scopes.length > 64 ||
        scopes.any((scope) => scope is! String || scope.length > 128) ||
        (nonce != null && (nonce is! String || nonce.length > 1024))) {
      return null;
    }

    return NativeSso(
      id: id,
      clientId: clientId,
      codeChallenge: challenge,
      scopes: List.unmodifiable(scopes.cast<String>()),
      state: state,
      redirectUri:
          redirectUri ??
          (id == null ? 'oxwald-sso://android' : 'oxwald-sso://desktop'),
      nonce: nonce as String?,
    );
  }
}

class NativeIngress {
  const NativeIngress({
    this.channel = const MethodChannel('ru.oxwald.pass/ingress'),
  });

  final MethodChannel channel;

  /// Drain initial events after installing the callback.
  void setEventsAvailableHandler(AsyncCallback? callback) {
    channel.setMethodCallHandler(
      callback == null
          ? null
          : (call) async {
              if (call.method == 'eventsAvailable') await callback();
            },
    );
  }

  Future<List<NativeEvent>> takeEvents() async {
    final List<Object?>? events;
    try {
      events = await channel.invokeListMethod<Object?>('takeEvents');
    } on MissingPluginException {
      return const [];
    }
    final parsed = <NativeEvent>[];
    for (final event in events ?? const []) {
      if (event is! Map<Object?, Object?>) continue;
      final type = event['type'];
      if (type == 'openUpdates') {
        parsed.add(const NativeOpenUpdates());
      } else if (type == 'releasePushChanged') {
        parsed.add(const NativeReleasePushChanged());
      } else if (type == 'macSso') {
        final request = NativeSso.parse(
          event,
          redirectUri: 'oxwald-sso://desktop',
        );
        if (request?.clientId == 'oxwald.buffer') parsed.add(request!);
      } else if (type == 'sso') {
        final id = event['id'];
        final NativeSso? request;
        if (id is int) {
          request = _parseDesktopSso(id, event['payload']);
          if (request == null) {
            await _completeDesktopSso(id, {'error': 'invalid_request'});
          }
        } else {
          request = NativeSso.parse(event);
        }
        if (request != null) parsed.add(request);
      } else if (type == 'link') {
        final rawUri = event['uri'];
        final uri = rawUri is String ? Uri.tryParse(rawUri) : null;
        if (uri != null &&
            (uri.scheme == 'oxwald-pass' ||
                (uri.scheme == 'https' &&
                    uri.host == 'oxwald.ru' &&
                    uri.path == '/pass/register'))) {
          parsed.add(NativeLink(uri));
        }
      } else if (type == 'share') {
        final rawUris = event['uris'];
        final rawMime = event['mime_type'];
        final rawText = event['text'];
        final uris = rawUris is List
            ? rawUris
                  .whereType<String>()
                  .map(Uri.tryParse)
                  .whereType<Uri>()
                  .where((uri) => uri.scheme == 'content')
                  .toList()
            : <Uri>[];
        parsed.add(
          NativeShare(
            rawMime is String ? rawMime : null,
            rawText is String ? rawText : null,
            List.unmodifiable(uris),
          ),
        );
      }
    }
    return parsed;
  }

  NativeSso? _parseDesktopSso(int id, Object? bytes) {
    if (bytes is! Uint8List) return null;
    try {
      final payload = jsonDecode(utf8.decode(bytes));
      return payload is Map<Object?, Object?>
          ? NativeSso.parse(payload, id: id)
          : null;
    } on FormatException {
      return null;
    }
  }

  Future<bool> completeSso(NativeSso request, {String? authorizationCode}) {
    final id = request.id;
    if (id != null) {
      return _completeDesktopSso(
        id,
        authorizationCode == null
            ? {'error': 'access_denied'}
            : {
                'authorization_code': authorizationCode,
                'state': request.state,
                'redirect_uri': request.redirectUri,
              },
      );
    }
    return _complete({
      'state': request.state,
      'authorization_code': authorizationCode,
    });
  }

  Future<bool> _completeDesktopSso(int id, Map<String, Object?> response) =>
      _complete({'id': id, 'response': jsonEncode(response)});

  Future<bool> _complete(Map<String, Object?> arguments) async =>
      await channel.invokeMethod<bool>('completeSso', arguments) ?? false;
}

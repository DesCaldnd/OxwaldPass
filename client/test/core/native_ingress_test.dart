import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_pass/core/native_ingress.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('ru.oxwald.pass/ingress');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const ingress = NativeIngress();
  const challenge = '1234567890123456789012345678901234567890123';

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    ingress.setEventsAvailableHandler(null);
  });

  test(
    'drains native release pushes without accepting an external link',
    () async {
      messenger.setMockMethodCallHandler(
        channel,
        (_) async => [
          {'type': 'openUpdates', 'uri': 'https://other.test/download'},
          {'type': 'releasePushChanged'},
          {'type': 'link', 'uri': 'https://other.test/download'},
        ],
      );

      final events = await ingress.takeEvents();
      expect(events, hasLength(2));
      expect(events.first, isA<NativeOpenUpdates>());
      expect(events.last, isA<NativeReleasePushChanged>());
    },
  );

  test(
    'drains cold-start links, filtered shares and valid desktop SSO',
    () async {
      final responses = <Map<Object?, Object?>>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'completeSso') {
          responses.add(call.arguments as Map<Object?, Object?>);
          return true;
        }
        return [
          {'type': 'link', 'uri': 'oxwald-pass://invite/OXW-AAAA'},
          {'type': 'link', 'uri': 'https://other.test'},
          {
            'type': 'share',
            'text': 'Shared text',
            'mime_type': 'text/plain',
            'uris': ['content://source/shared', 'file:///foreign/file'],
          },
          {
            'type': 'sso',
            'id': 42,
            'payload': Uint8List.fromList(
              utf8.encode(
                jsonEncode({
                  'client_id': 'example',
                  'code_challenge': challenge,
                  'state': 'nonce',
                  'scopes': ['openid'],
                  'redirect_uri': 'https://other.test',
                }),
              ),
            ),
          },
          {
            'type': 'sso',
            'id': 43,
            'payload': Uint8List.fromList([255]),
          },
        ];
      });

      final events = await ingress.takeEvents();
      expect(events, hasLength(3));
      expect((events[0] as NativeLink).uri.host, 'invite');
      expect((events[1] as NativeShare).uris.single.scheme, 'content');
      final sso = events[2] as NativeSso;
      expect(sso.clientId, 'example');
      expect(sso.redirectUri, 'oxwald-sso://desktop');
      expect(
        await ingress.completeSso(sso, authorizationCode: 'generated-code'),
        isTrue,
      );
      expect(responses[0]['id'], 43);
      expect(jsonDecode(responses[0]['response'] as String), {
        'error': 'invalid_request',
      });
      expect(jsonDecode(responses[1]['response'] as String), {
        'authorization_code': 'generated-code',
        'state': 'nonce',
        'redirect_uri': 'oxwald-sso://desktop',
      });
    },
  );

  test(
    'rejects malformed PKCE requests and completes Android with its state',
    () async {
      final android = NativeSso.parse({
        'client_id': 'example',
        'code_challenge': challenge,
        'state': 'nonce',
      })!;
      expect(android.redirectUri, 'oxwald-sso://android');
      expect(
        NativeSso.parse({
          'client_id': 'example',
          'code_challenge': challenge,
          'code_challenge_method': 'plain',
          'state': 'nonce',
        }),
        isNull,
      );
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'completeSso');
        expect(call.arguments, {'state': 'nonce', 'authorization_code': null});
        return true;
      });
      expect(await ingress.completeSso(android), isTrue);
    },
  );
}

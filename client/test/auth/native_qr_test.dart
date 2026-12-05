import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/features/auth/native_qr.dart';
import 'package:oxwald_pass/features/auth/native_qr_data.dart';
import 'package:qr_flutter/qr_flutter.dart';

const _id = '018f00d0-5678-7abc-abcd-000000000001';
const _scanToken = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

class _MemorySession implements SessionStorage {
  String? value;

  @override
  Future<String?> read(String issuer) async => value;

  @override
  Future<void> write(String issuer, String session) async => value = session;

  @override
  Future<void> delete(String issuer) async => value = null;
}

http.Response _json(JsonObject value, [int status = 200]) =>
    http.Response.bytes(
      utf8.encode(jsonEncode(value)),
      status,
      headers: {'content-type': 'application/json; charset=utf-8'},
    );

void main() {
  test('OAuth Device Flow QR accepts only the trusted Pass device route', () {
    const accepted = 'https://oxwald.ru/pass/device?user_code=BCDF-GHJL';
    expect(NativeDeviceQrScan.parse(accepted)?.userCode, 'BCDF-GHJL');
    for (final link in [
      accepted.replaceFirst('https:', 'http:'),
      accepted.replaceFirst('oxwald.ru', 'oxwald.ru.example.invalid'),
      accepted.replaceFirst('/device', '/device/passkey'),
      '$accepted&user_code=NPQR-STVW',
      '$accepted&redirect_uri=https://example.invalid',
      '$accepted#fragment',
    ]) {
      expect(NativeDeviceQrScan.parse(link), isNull, reason: link);
    }
    const challenge = '0123456789abcdef';
    final details = NativeDeviceQrDetails(
      userCode: 'BCDF-GHJL',
      clientId: 'oxwald.buffer',
      appName: 'OxwaldBuffer',
      proofChallenge: challenge,
      scopes: const [],
    );
    expect(
      String.fromCharCodes(details.approvalMessage('session', true)),
      'oxwald-native-device-qr-v1\nsession\noxwald.buffer\nBCDF-GHJL\n$challenge\ntrue',
    );
  });
  test('accepts only OxwaldPass QR links with a single ID and scan token', () {
    final link = const NativeQrScan(_id, _scanToken).uri.toString();
    final scan = NativeQrScan.parse(link)!;
    expect(scan.id, _id);
    expect(scan.token, _scanToken);
    expect(
      utf8.decode(scan.approvalMessage(27, true)),
      'oxwald-native-qr:v1:$_id:$_scanToken:27:true',
    );
    for (final invalid in [
      link.replaceFirst('oxwald-pass', 'https'),
      link.replaceFirst('qr-login', 'unknown'),
      '$link&token=$_scanToken',
      '$link#fragment',
      link.replaceFirst(_scanToken, '%FF'),
      link.replaceFirst(_id, 'not-an-id'),
    ]) {
      expect(NativeQrScan.parse(invalid), isNull);
    }
  });

  testWidgets(
    'QR login polls with its private verifier and saves approved tokens',
    (tester) async {
      final storage = _MemorySession();
      String? copiedUri;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          copiedUri =
              (call.arguments as Map<Object?, Object?>)['text'] as String;
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      String? challenge;
      String? verifier;
      final api = PassApi(
        storage: storage,
        client: MockClient((request) async {
          expect(request.headers['authorization'], isNull);
          final body = jsonDecode(request.body) as JsonObject;
          if (request.url.path.endsWith('/start')) {
            expect(body.containsKey('verifier'), isFalse);
            challenge = body['challenge'] as String;
            return _json({
              'id': _id,
              'scan_token': _scanToken,
              'expected_number': 27,
              'expires_at': DateTime.now()
                  .toUtc()
                  .add(const Duration(minutes: 2))
                  .toIso8601String(),
            }, 201);
          }
          verifier = body['verifier'] as String;
          expect(body['id'], _id);
          expect(body.containsKey('scan_token'), isFalse);
          expect(
            base64UrlEncode(
              sha256.convert(ascii.encode(verifier!)).bytes,
            ).replaceAll('=', ''),
            challenge,
          );
          return _json({
            'state': 'approved',
            'tokens': {
              'access_token': 'fixture-access',
              'refresh_token': 'fixture-refresh',
              'expires_in': 900,
              'session_id': 'fixture-session',
              'user': {'id': 'fixture-user', 'display_name': 'Fixture'},
            },
          });
        }),
      );
      addTearDown(api.close);
      await tester.pumpWidget(
        MaterialApp(
          theme: OxwaldTheme.dark(accent: OxwaldAccents.id),
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () => QrSignIn.show(context, api),
                child: const Text('Открыть QR'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Открыть QR'));
      await tester.pumpAndSettle();
      expect(find.text('27'), findsOneWidget);
      expect(find.byType(QrImageView), findsOneWidget);
      final copy = find.text('Копировать ссылку');
      await tester.ensureVisible(copy);
      await tester.tap(copy);
      await tester.pump();
      expect(copiedUri, const NativeQrScan(_id, _scanToken).uri.toString());
      expect(copiedUri, isNot(contains(challenge!)));
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(verifier, isNotNull);
      expect(copiedUri, isNot(contains(verifier!)));
      expect(api.session.value?.userId, 'fixture-user');
      expect(storage.value, contains('fixture-session'));
      expect(find.byType(QrImageView), findsNothing);
    },
  );

  testWidgets(
    'approver inspects the scan with an active session and sees choices',
    (tester) async {
      final api = PassApi(
        storage: _MemorySession(),
        client: MockClient((request) async {
          expect(request.url.path, '/pass/api/v1/auth/qr/inspect');
          expect(request.headers['authorization'], 'Bearer approver-access');
          expect(jsonDecode(request.body), {
            'id': _id,
            'scan_token': _scanToken,
          });
          return _json({
            'device_name': 'OxwaldPass для Windows',
            'choices': [16, 27, 38],
          });
        }),
      );
      addTearDown(api.close);
      await api.acceptTokens({
        'access_token': 'approver-access',
        'refresh_token': 'approver-refresh',
        'expires_in': 900,
        'session_id': 'approver-session',
        'user': {'id': 'approver-user'},
      });
      await tester.pumpWidget(
        MaterialApp(
          theme: OxwaldTheme.dark(accent: OxwaldAccents.id),
          home: Scaffold(
            body: QrApprover(
              api: api,
              initialLink: const NativeQrScan(_id, _scanToken).uri.toString(),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('OxwaldPass для Windows'), findsOneWidget);
      for (final choice in ['16', '27', '38']) {
        expect(find.text(choice), findsOneWidget);
      }
    },
  );
}

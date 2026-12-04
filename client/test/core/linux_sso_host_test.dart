import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_auth/oxwald_auth.dart';
import 'package:oxwald_pass/core/linux_sso_host.dart';

void main() {
  test(
    'serves the OxwaldAuth framing to a Linux peer of the same UID',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'oxwald-pass-sso-',
      );
      try {
        expect(
          (await Process.run('/bin/chmod', ['0700', directory.path])).exitCode,
          0,
        );
        final host = await LinuxSsoHost.start((request) async {
          expect(request.clientId, 'sample');
          expect(request.state, 'nonce');
          return 'authorization-code';
        }, runtimeDirectory: directory.path);
        expect(host, isNotNull);
        try {
          final socket = File('${directory.path}/oxwald-pass/sso.sock');
          expect((await socket.stat()).mode & 0x1ff, 0x180);
          final broker = UnixSocketSsoBroker(
            socketPath: socket.path,
            timeout: const Duration(seconds: 5),
          );
          final result = await broker.requestAuthorization(
            const DesktopSsoRequest(
              clientId: 'sample',
              codeChallenge: '1234567890123456789012345678901234567890123',
              scopes: ['openid'],
              state: 'nonce',
            ),
          );
          expect(result?.authorizationCode, 'authorization-code');
          expect(result?.redirectUri, 'oxwald-sso://desktop');
        } finally {
          await host?.close();
        }
      } finally {
        await directory.delete(recursive: true);
      }
    },
    skip: !Platform.isLinux,
  );
}

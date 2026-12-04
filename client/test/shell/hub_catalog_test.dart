import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:grpc/grpc.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/shell/hub_catalog.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

class _Apps extends AppsServiceBase {
  final manifests = [
    AppManifest(appId: 'oxwald-pass', name: 'OxwaldPass'),
    AppManifest(appId: 'hub-alias', androidPackage: 'ru.oxwald.pass'),
  ];

  @override
  Future<ListAppsResponse> listApps(
    ServiceCall call,
    ListAppsRequest request,
  ) async {
    expect(request.tierFilter, AppTier.APP_TIER_ECOSYSTEM);
    return ListAppsResponse(apps: manifests);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  test(
    'the server catalog omits the running hub and keeps companion apps',
    () async {
      final service = _Apps();
      final server = Server.create(services: [service]);
      await server.serve(address: InternetAddress.loopbackIPv4, port: 0);
      addTearDown(server.shutdown);
      final api = PassApi(
        issuer: Uri.parse('http://127.0.0.1:${server.port}/pass'),
      );
      addTearDown(api.close);
      api.session.value = PassSession(
        accessToken: 'access',
        refreshToken: 'refresh',
        expiresAt: DateTime.now().add(const Duration(minutes: 5)),
        sessionId: 'session',
        user: {'id': 'user'},
      );
      final catalog = PassHubCatalog(api);

      expect(await catalog.listApps(), isEmpty);

      service.manifests.add(
        AppManifest(
          appId: 'oxwald-player',
          name: 'OxwaldPlayer',
          androidPackage: 'ru.oxwald.player',
        ),
      );
      final app = (await catalog.listApps()).single;
      expect(app.manifest.appId, 'oxwald-player');
      expect(app.supported, isFalse);
      expect(app.installed, isFalse);
    },
  );
}

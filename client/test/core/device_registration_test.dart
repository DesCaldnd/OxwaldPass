import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:grpc/grpc.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:oxwald_pass/core/device_registration.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

class FixtureDevices extends proto.DevicesServiceBase {
  proto.Device? device;
  int registrations = 0;

  @override
  Future<proto.ListMyDevicesResponse> listMyDevices(
    ServiceCall call,
    proto.ListMyDevicesRequest request,
  ) async {
    expect(request.includeRevoked, isTrue);
    return proto.ListMyDevicesResponse(devices: [?device]);
  }

  @override
  Future<proto.RegisterDeviceResponse> registerDevice(
    ServiceCall call,
    proto.RegisterDeviceRequest request,
  ) async {
    registrations++;
    expect(request.ed25519Pub, hasLength(32));
    device = proto.Device(deviceId: 'device-a', ed25519Pub: request.ed25519Pub);
    return proto.RegisterDeviceResponse(device: device);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'registers once, attaches restored sessions and keeps revoked devices',
    () async {
      FlutterSecureStorage.setMockInitialValues({});
      final service = FixtureDevices();
      final server = Server.create(services: [service]);
      await server.serve(address: InternetAddress.loopbackIPv4, port: 0);
      addTearDown(server.shutdown);
      var attached = 0;

      DeviceRegistration client(String sessionId) {
        final api = PassApi(
          issuer: Uri.parse('http://127.0.0.1:${server.port}/pass'),
          client: MockClient((request) async {
            expect(request.method, 'PUT');
            expect(request.url.path, '/pass/api/v1/sessions/current/device');
            expect(request.headers['authorization'], 'Bearer client-token');
            expect(jsonDecode(request.body), {'device_id': 'device-a'});
            attached++;
            return http.Response('', 204);
          }),
        );
        addTearDown(api.close);
        api.session.value = PassSession(
          accessToken: 'client-token',
          refreshToken: 'refresh-token',
          expiresAt: DateTime.now().add(const Duration(minutes: 5)),
          sessionId: sessionId,
          user: {'id': 'user-a'},
        );
        return DeviceRegistration.of(api);
      }

      final first = client('session-a');
      expect(
        await Future.wait([first.ensureRegistered(), first.ensureRegistered()]),
        ['device-a', 'device-a'],
      );
      expect(first.currentDeviceId, 'device-a');
      expect(await client('session-b').ensureRegistered(), 'device-a');
      expect(service.registrations, 1);
      expect(attached, 2);

      service.device!.revokedAt = proto.Timestamp.fromDateTime(DateTime.now());
      expect(await client('session-c').ensureRegistered(), 'device-a');
      expect(service.registrations, 1);
      expect(attached, 2);
    },
  );
}

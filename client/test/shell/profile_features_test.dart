import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/core/pass_api.dart';
import 'package:oxwald_pass/features/devices/devices_screen.dart';
import 'package:oxwald_pass/features/profile/admin_screen.dart';
import 'package:oxwald_pass/features/profile/totp_panel.dart';
import 'package:oxwald_pass/features/profile/vault_panel.dart';
import 'package:oxwald_proto/oxwald_proto.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:url_launcher_platform_interface/url_launcher_platform_interface.dart';

class _BrowserFixture extends UrlLauncherPlatform {
  final calls = <({String url, PreferredLaunchMode mode})>[];

  @override
  Null get linkDelegate => null;

  @override
  Future<bool> launchUrl(String url, LaunchOptions options) async {
    calls.add((url: url, mode: options.mode));
    return false;
  }
}

class _AdminFixture implements AdminData {
  RegistrationMode registrationMode = RegistrationMode.invite;
  final requests = <JsonObject>[
    {
      'id': 'r1',
      'username': 'candidate',
      'email': 'candidate@example.test',
      'status': 'PENDING',
    },
  ];
  final invitations = <JsonObject>[];
  InviteTarget? selectedTarget;
  final target = (type: 'TEAM', id: 'group-1', label: 'Команда · Проект');

  @override
  Future<RegistrationMode> mode() async => registrationMode;

  @override
  Future<void> setMode(RegistrationMode mode) async => registrationMode = mode;

  @override
  Future<List<JsonObject>> invites() async => invitations;

  @override
  Future<List<JsonObject>> accessRequests() async => requests;

  @override
  Future<List<InviteTarget>> inviteTargets() async => [noInviteTarget, target];

  @override
  Future<JsonObject> createInvite(InviteTarget target) async {
    selectedTarget = target;
    final invitation = <String, Object?>{
      'id': 'i1',
      'code': 'OXW-DEMO',
      'share_url': 'https://example.test/pass/register?invite=demo',
      'used_count': 0,
      'max_uses': 1,
    };
    invitations.add(invitation);
    return invitation;
  }

  @override
  Future<void> revokeInvite(String id) async =>
      invitations.single['revoked_at'] = 'now';

  @override
  Future<void> review(String id, {required bool approve}) async {
    expect(id, 'r1');
    requests.single['status'] = approve ? 'APPROVED' : 'REJECTED';
  }
}

class _DeviceFixture implements DevicesData {
  @override
  String? get currentDeviceId => device.deviceId;

  final active = <DeviceSession>[
    const DeviceSession(id: 'active', name: 'Это устройство', current: true),
    const DeviceSession(id: 'other', name: 'Другой экран', current: false),
  ];
  final revoked = <String>[];
  final device = Device(
    deviceId: 'device-1',
    name: 'Тестовое устройство',
    platform: DevicePlatform.DEVICE_PLATFORM_LINUX,
    ed25519Pub: List.filled(32, 1),
  );

  @override
  Future<List<Device>> devices() async => [device];

  @override
  Future<List<DeviceSession>> sessions() async => active;

  @override
  Future<void> revokeDevice(String id) async {
    revoked.add(id);
    device.revokedAt = Timestamp.fromDateTime(DateTime.utc(2030));
  }

  @override
  Future<void> revokeSession(String id) async {
    revoked.add(id);
    active.removeWhere((session) => session.id == id);
  }

  @override
  Future<void> revokeOtherSessions() async =>
      active.removeWhere((session) => !session.current);
}

Future<void> _open(WidgetTester tester, Widget child) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(450, 900);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  await tester.pumpWidget(
    MaterialApp(
      theme: OxwaldTheme.dark(),
      home: Scaffold(body: child),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'macOS passkey enrollment opens the issuer security page in a browser',
    (tester) async {
      final api = PassApi(
        issuer: Uri.parse('https://account.example.test/pass'),
      );
      addTearDown(api.close);
      final previousLauncher = UrlLauncherPlatform.instance;
      final browser = _BrowserFixture();
      UrlLauncherPlatform.instance = browser;
      addTearDown(() => UrlLauncherPlatform.instance = previousLauncher);
      await _open(tester, TotpPanel(api: api, enabled: false));

      await tester.tap(find.text('Добавить ключ доступа'));
      await tester.pumpAndSettle();

      expect(browser.calls, [
        (
          url: 'https://account.example.test/pass/security',
          mode: PreferredLaunchMode.externalApplication,
        ),
      ]);
      expect(
        find.text('Не удалось открыть страницу безопасности в браузере.'),
        findsOneWidget,
      );
    },
    variant: TargetPlatformVariant({TargetPlatform.macOS}),
  );

  testWidgets('owner changes mode and approves a registration request', (
    tester,
  ) async {
    final data = _AdminFixture();
    await _open(tester, AdminScreen(data: data));
    await tester.tap(find.text('По заявке'));
    await tester.pumpAndSettle();
    expect(data.registrationMode, RegistrationMode.approval);

    await tester.tap(find.text('candidate'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Одобрить'));
    await tester.pumpAndSettle();
    expect(find.text('Одобрена'), findsOneWidget);
  });

  testWidgets(
    'owner can target a group, view its invitation QR, and revoke it',
    (tester) async {
      final data = _AdminFixture();
      await _open(tester, AdminScreen(data: data));
      await tester.tap(find.text('Создать приглашение'));
      await tester.pumpAndSettle();
      await tester.tap(find.text(data.target.label));
      await tester.pumpAndSettle();
      expect(data.selectedTarget, data.target);
      expect(find.byType(QrImageView), findsOneWidget);

      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Отозвать OXW-DEMO'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Отозвать'));
      await tester.pumpAndSettle();
      expect(find.text('Отозвано'), findsOneWidget);
    },
  );

  testWidgets(
    'devices show Ed25519 fingerprint and revoke a noncurrent session',
    (tester) async {
      final data = _DeviceFixture();
      await _open(tester, DevicesScreen(data: data));
      await tester.tap(find.text(data.device.name));
      await tester.pumpAndSettle();
      expect(find.byType(OxwaldFingerprintBox), findsOneWidget);
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Отозвать сеанс Другой экран'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Отозвать'));
      await tester.pumpAndSettle();
      expect(data.revoked, ['other']);
      expect(find.text('Текущий'), findsOneWidget);
      expect(find.text('Другой экран'), findsNothing);
    },
  );

  testWidgets('vault refreshes aggregate usage without any blob actions', (
    tester,
  ) async {
    var loads = 0;
    await _open(
      tester,
      VaultPanel(
        loadUsage: () async {
          loads++;
          return {
            'used_bytes': loads * 1024,
            'quota_bytes': 512 * 1024,
            'apps': [
              {
                'name': 'OxwaldPlayer',
                'blob_count': loads,
                'used_bytes': loads * 1024,
              },
            ],
          };
        },
      ),
    );
    expect(find.text('1 объектов'), findsOneWidget);
    await tester.tap(find.byTooltip('Обновить данные хранилища'));
    await tester.pumpAndSettle();
    expect(find.text('2 объектов'), findsOneWidget);
    expect(loads, 2);
  });
}

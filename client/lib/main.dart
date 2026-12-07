import 'dart:async';

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;
import 'package:package_info_plus/package_info_plus.dart';

import 'core/device_registration.dart';
import 'core/pass_api.dart';
import 'core/updates/companion_updater.dart';
import 'core/updates/release_updater.dart';
import 'core/updates/release_push.dart';
import 'features/auth/auth_ingress.dart';
import 'features/auth/auth_screen.dart';
import 'features/auth/native_qr.dart';
import 'features/devices/devices_screen.dart';
import 'features/dropzone/dropzone_host.dart';
import 'features/dropzone/dropzone_router.dart';
import 'features/feed/feed_screen.dart';
import 'features/profile/admin_screen.dart';
import 'features/profile/profile_screen.dart';
import 'features/pulse/pulse_screen.dart';
import 'shell/hub_catalog.dart';
import 'shell/hub_shell.dart';

void main() {
  runApp(const OxwaldPassApp());
}

class OxwaldPassApp extends StatefulWidget {
  const OxwaldPassApp({super.key});

  @override
  State<OxwaldPassApp> createState() => _OxwaldPassAppState();
}

class _OxwaldPassAppState extends State<OxwaldPassApp> {
  late final _api = PassApi();
  late final _catalog = PassHubCatalog(_api);
  late final _devices = PassDevicesData(_api);
  late final _admin = PassAdminData(_api);
  late final _updater = ReleaseUpdater.production();
  late final _companionUpdater = CompanionUpdater.production(_api);
  late final _bufferUpdater = CompanionUpdater.bufferProduction(_api);
  late final _foodUpdater = CompanionUpdater.production(
    _api,
    appId: foodAppId,
    name: 'OxwaldFood',
    asset: 'OxwaldFood-android.apk',
    repository: 'DesCaldnd/OxwaldFood',
    detachedRsa: false,
    ed25519PublicKey: const String.fromEnvironment(
      'OXWALD_FOOD_RELEASE_ED25519',
    ),
    certificateSha256: const String.fromEnvironment(
      'OXWALD_FOOD_APK_CERT_SHA256',
    ),
  );
  late final _playerUpdater = CompanionUpdater.playerProduction(_api);
  late final _releasePush = ReleasePush(_api);
  AppLifecycleListener? _lifecycle;
  int _updatesRequest = 0;
  bool _restoring = true;
  bool _restoreFailed = false;
  ThemeMode _themeMode = ThemeMode.dark;
  String? _themeUser;
  String? _deviceSession;

  @override
  void initState() {
    super.initState();
    _api.session.addListener(_syncTheme);
    _api.session.addListener(_syncDevice);
    if (ReleasePush.supported) {
      _lifecycle = AppLifecycleListener(onResume: _syncReleasePush);
    }
    unawaited(_restore());
  }

  void _syncDevice() {
    final sessionId = _api.session.value?.sessionId;
    if (_deviceSession == sessionId) return;
    _deviceSession = sessionId;
    if (sessionId != null) {
      unawaited(_registerDevice());
    } else {
      _updatesRequest = 0;
    }
    _syncReleasePush();
  }

  void _syncReleasePush() {
    if (ReleasePush.supported &&
        !_restoreFailed &&
        (!_restoring || _api.session.value != null)) {
      unawaited(_releasePush.sync());
    }
  }

  Future<void> _registerDevice() async {
    try {
      await DeviceRegistration.of(_api).ensureRegistered();
    } on Exception {
      // The Devices screen retries after an offline launch.
    } on StateError {
      // The session can end while registration is in progress.
    }
  }

  void _syncTheme() {
    final userId = _api.session.value?.userId;
    if (_themeUser == userId) return;
    _themeUser = userId;
    if (userId == null) {
      _setTheme(proto.ThemeMode.THEME_MODE_DARK);
    } else {
      unawaited(_restoreTheme(userId));
    }
  }

  Future<void> _restoreTheme(String userId) async {
    try {
      final response = await proto.UserServiceClient(
        _api.grpcChannel,
      ).getMyProfile(proto.GetMyProfileRequest(), options: _api.grpcOptions);
      if (mounted && _themeUser == userId) {
        _setTheme(response.profile.theme.themeMode);
      }
    } on Exception {
      // The design-system default remains available during offline sign-in.
    }
  }

  void _setTheme(proto.ThemeMode preference) => setState(() {
    _themeMode = switch (preference) {
      proto.ThemeMode.THEME_MODE_SYSTEM => ThemeMode.system,
      proto.ThemeMode.THEME_MODE_LIGHT => ThemeMode.light,
      _ => ThemeMode.dark,
    };
  });

  Future<void> _restore() async {
    setState(() {
      _restoring = true;
      _restoreFailed = false;
    });
    try {
      await _api.restore();
    } on Exception {
      if (mounted) setState(() => _restoreFailed = true);
    } finally {
      if (mounted) {
        setState(() => _restoring = false);
        _syncReleasePush();
      }
    }
  }

  @override
  void dispose() {
    _api.session.removeListener(_syncTheme);
    _api.session.removeListener(_syncDevice);
    _lifecycle?.dispose();
    if (ReleasePush.supported) _releasePush.dispose();
    _updater.close();
    _companionUpdater?.close();
    _bufferUpdater?.close();
    _foodUpdater?.close();
    _playerUpdater?.close();
    _api.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'OxwaldPass',
      theme: OxwaldTheme.light(accent: OxwaldAccents.id),
      darkTheme: OxwaldTheme.dark(accent: OxwaldAccents.id),
      themeMode: _themeMode,
      debugShowCheckedModeBanner: false,
      home: DropzoneHost(
        api: _api,
        router: DropzoneRouter(_catalog),
        builder: (_, share, openDropzone) => AuthIngress(
          api: _api,
          onShare: share,
          onOpenUpdates: () => setState(() => _updatesRequest++),
          onReleasePushChanged: _syncReleasePush,
          child: ValueListenableBuilder<PassSession?>(
            valueListenable: _api.session,
            builder: (context, session, _) =>
                _buildSession(context, session, openDropzone),
          ),
        ),
      ),
    );
  }

  Widget _buildSession(
    BuildContext context,
    PassSession? session,
    VoidCallback? openDropzone,
  ) {
    if (_restoring) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_restoreFailed) {
      return Scaffold(
        body: OxwaldEmptyState(
          icon: Icons.lock_outline_rounded,
          title: 'Не удалось восстановить сеанс',
          action: OxwaldButton(label: 'Повторить', onPressed: _restore),
        ),
      );
    }
    if (session == null) {
      return AuthScreen(
        api: _api,
        initialInviteCode: AuthIngress.inviteCodeOf(context),
        onQr: () => QrSignIn.show(context, _api),
      );
    }
    return HubShell(
      key: ValueKey(session.userId),
      updatesRequest: _updatesRequest,
      session: session,
      catalog: _catalog,
      updater: _updater,
      companionUpdater: _companionUpdater,
      bufferUpdater: _bufferUpdater,
      foodUpdater: _foodUpdater,
      playerUpdater: _playerUpdater,
      installedVersion: () async => (await PackageInfo.fromPlatform()).version,
      onLogout: _api.logout,
      onOpenDropzone: openDropzone,
      onApproveSignIn: () => unawaited(QrApprover.show(context, _api)),
      screens: {
        HubDestination.pulse: (_) => PulseScreen(api: _api),
        HubDestination.devices: (_) => DevicesScreen(data: _devices),
        if (session.isOwner)
          HubDestination.admin: (_) => AdminScreen(data: _admin),
      },
      feedBuilder: (_, openUpdates) => FeedScreen(
        api: _api,
        openUpdates:
            _companionUpdater == null &&
                _bufferUpdater == null &&
                _foodUpdater == null &&
                _playerUpdater == null
            ? null
            : openUpdates,
      ),
      profileBuilder: (_, openUpdates, openAdmin) => ProfileScreen(
        api: _api,
        session: session,
        onOpenUpdates: openUpdates,
        releasePush: ReleasePush.supported ? _releasePush : null,
        onOpenAdmin: openAdmin,
        onThemeChanged: _setTheme,
      ),
    );
  }
}

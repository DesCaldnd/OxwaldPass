import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

import '../../core/device_registration.dart';
import '../../core/pass_api.dart';

class DeviceSession {
  const DeviceSession({
    required this.id,
    required this.name,
    required this.current,
    this.appId,
    this.ip,
  });

  factory DeviceSession.fromJson(JsonObject json) => DeviceSession(
    id: json['id'] as String,
    name: (json['device_name'] as String?) ?? 'Сеанс',
    current: json['current'] == true,
    appId: json['app_id'] as String?,
    ip: json['ip'] as String?,
  );

  final String id;
  final String name;
  final bool current;
  final String? appId;
  final String? ip;
}

abstract interface class DevicesData {
  String? get currentDeviceId;
  Future<List<Device>> devices();
  Future<List<DeviceSession>> sessions();
  Future<void> revokeDevice(String id);
  Future<void> revokeSession(String id);
  Future<void> revokeOtherSessions();
}

class PassDevicesData implements DevicesData {
  PassDevicesData(this._api);

  final PassApi _api;
  late final _devices = DevicesServiceClient(_api.grpcChannel);

  @override
  String? get currentDeviceId => DeviceRegistration.of(_api).currentDeviceId;

  @override
  Future<List<Device>> devices() async {
    await DeviceRegistration.of(_api).ensureRegistered();
    final response = await _devices.listMyDevices(
      ListMyDevicesRequest(includeRevoked: true),
      options: _api.grpcOptions,
    );
    return response.devices;
  }

  @override
  Future<List<DeviceSession>> sessions() async {
    final response = await _api.request('GET', 'sessions');
    final values = response['sessions'] as List<Object?>;
    return values.cast<JsonObject>().map(DeviceSession.fromJson).toList();
  }

  @override
  Future<void> revokeDevice(String id) async {
    await _devices.revokeDevice(
      RevokeDeviceRequest(deviceId: id),
      options: _api.grpcOptions,
    );
  }

  @override
  Future<void> revokeSession(String id) async {
    await _api.request('DELETE', 'sessions/${Uri.encodeComponent(id)}');
  }

  @override
  Future<void> revokeOtherSessions() async {
    await _api.request(
      'POST',
      'sessions/revoke-all',
      body: {'keep_current': true},
    );
  }
}

class DevicesScreen extends StatefulWidget {
  const DevicesScreen({super.key, required this.data});

  final DevicesData data;

  @override
  State<DevicesScreen> createState() => _DevicesScreenState();
}

class _DevicesScreenState extends State<DevicesScreen> {
  late Future<List<Device>> _devices;
  late Future<List<DeviceSession>> _sessions;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  void _reload() {
    _devices = widget.data.devices();
    _sessions = widget.data.sessions();
  }

  Future<void> _revoke({
    required String title,
    required String message,
    required Future<void> Function() action,
  }) async {
    if (_busy) return;
    final confirmed = await OxwaldAdaptiveModal.confirm(
      context: context,
      title: title,
      message: message,
      confirmLabel: 'Отозвать',
      cancelLabel: 'Отмена',
      isDanger: true,
    );
    if (confirmed != true || !mounted || _busy) return;
    setState(() => _busy = true);
    try {
      await action();
      if (mounted) setState(_reload);
    } on Exception {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Не удалось отозвать доступ.')),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _showDevice(Device device) => OxwaldAdaptiveModal.show<void>(
    context: context,
    title: device.name,
    builder: (context) {
      final fingerprint = device.ed25519Pub.isEmpty
          ? null
          : sha256.convert(device.ed25519Pub).toString();
      return Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: OxwaldSpacing.s12,
        children: [
          Text(
            _platformName(device.platform),
            style: context.oxText.bodyMedium,
          ),
          if (fingerprint != null)
            OxwaldFingerprintBox(
              fingerprint: fingerprint,
              label: 'Ed25519 · SHA-256',
              onCopy: () => Clipboard.setData(ClipboardData(text: fingerprint)),
            ),
          if (device.hasLastSeenAt())
            Text(
              'Последняя активность · ${MaterialLocalizations.of(context).formatCompactDate(device.lastSeenAt.toDateTime().toLocal())}',
              style: context.oxText.caption,
            ),
          if (device.hasRevokedAt())
            const Text('Доступ отозван')
          else
            OxwaldButton(
              label: 'Отозвать устройство',
              variant: OxwaldButtonVariant.danger,
              onPressed: _busy
                  ? null
                  : () {
                      Navigator.of(context).pop();
                      _revoke(
                        title: 'Отозвать устройство?',
                        message: device.name,
                        action: () => widget.data.revokeDevice(device.deviceId),
                      );
                    },
            ),
        ],
      );
    },
  );

  @override
  Widget build(BuildContext context) => ListView(
    padding: context.oxDensity.pagePadding,
    children: [
      Align(
        alignment: Alignment.centerRight,
        child: OxwaldIconButton(
          icon: Icons.refresh_rounded,
          semanticLabel: 'Обновить список устройств и сеансов',
          tooltip: 'Обновить список',
          onPressed: _busy ? null : () => setState(_reload),
        ),
      ),
      FutureBuilder<List<Device>>(
        future: _devices,
        builder: (context, snapshot) => OxwaldGroupedList(
          header: 'Устройства',
          children: [
            if (snapshot.hasError)
              const OxwaldListTile(title: 'Не удалось загрузить устройства')
            else if (!snapshot.hasData)
              const OxwaldListTile(title: 'Загрузка…')
            else if (snapshot.data!.isEmpty)
              const OxwaldListTile(title: 'Нет зарегистрированных устройств')
            else
              for (final device in snapshot.data!)
                OxwaldListTile(
                  title: device.name,
                  subtitle: _platformName(device.platform),
                  value: device.hasRevokedAt()
                      ? 'Отозвано'
                      : device.deviceId == widget.data.currentDeviceId
                      ? 'Это устройство'
                      : null,
                  leading: OxwaldIconTile(
                    icon:
                        device.platform ==
                            DevicePlatform.DEVICE_PLATFORM_ANDROID
                        ? Icons.phone_android_rounded
                        : Icons.devices_outlined,
                  ),
                  showChevron: true,
                  onTap: () => _showDevice(device),
                ),
          ],
        ),
      ),
      const SizedBox(height: OxwaldSpacing.s20),
      FutureBuilder<List<DeviceSession>>(
        future: _sessions,
        builder: (context, snapshot) => OxwaldGroupedList(
          header: 'Активные сеансы',
          children: [
            if (snapshot.hasError)
              const OxwaldListTile(title: 'Не удалось загрузить сеансы')
            else if (!snapshot.hasData)
              const OxwaldListTile(title: 'Загрузка…')
            else if (snapshot.data!.isEmpty)
              const OxwaldListTile(title: 'Нет активных сеансов')
            else ...[
              for (final session in snapshot.data!)
                OxwaldListTile(
                  title: session.name,
                  subtitle: [
                    session.appId,
                    session.ip,
                  ].whereType<String>().join(' · '),
                  leading: const OxwaldIconTile(icon: Icons.key_rounded),
                  trailing: session.current
                      ? const OxwaldBadge(label: 'Текущий', tone: OxwaldTone.ok)
                      : OxwaldIconButton(
                          icon: Icons.logout_rounded,
                          semanticLabel: 'Отозвать сеанс ${session.name}',
                          tooltip: 'Отозвать сеанс ${session.name}',
                          onPressed: _busy
                              ? null
                              : () => _revoke(
                                  title: 'Отозвать сеанс?',
                                  message: session.name,
                                  action: () =>
                                      widget.data.revokeSession(session.id),
                                ),
                        ),
                ),
              if (snapshot.data!.any((session) => !session.current))
                OxwaldListTile(
                  title: 'Отозвать остальные сеансы',
                  leading: const OxwaldIconTile(icon: Icons.logout_rounded),
                  onTap: _busy
                      ? null
                      : () => _revoke(
                          title: 'Отозвать остальные сеансы?',
                          message: 'Текущий сеанс останется активным.',
                          action: widget.data.revokeOtherSessions,
                        ),
                ),
            ],
          ],
        ),
      ),
    ],
  );
}

String _platformName(DevicePlatform platform) => switch (platform) {
  DevicePlatform.DEVICE_PLATFORM_ANDROID => 'Android',
  DevicePlatform.DEVICE_PLATFORM_LINUX => 'Linux',
  DevicePlatform.DEVICE_PLATFORM_WINDOWS => 'Windows',
  DevicePlatform.DEVICE_PLATFORM_MACOS => 'macOS',
  DevicePlatform.DEVICE_PLATFORM_WEB => 'Web',
  DevicePlatform.DEVICE_PLATFORM_SERVER_WORKER => 'Сервер',
  _ => 'Неизвестная платформа',
};

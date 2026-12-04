import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:url_launcher/url_launcher.dart';

import '../core/updates/release_updater.dart';

class UpdateController extends ChangeNotifier {
  UpdateController(this._updater, this._installedVersion);

  final ReleaseUpdater _updater;
  final Future<String> Function() _installedVersion;
  AvailableUpdate? available;
  String? installedVersion;
  String? error;
  bool checking = false;
  bool installing = false;
  bool installerOpened = false;
  bool awaitingInstallPermission = false;
  double progress = 0;
  bool _disposed = false;

  bool get isSupported => _updater.isSupported;

  Future<void> check() async {
    if (checking || installing) return;
    checking = true;
    error = null;
    installerOpened = false;
    _publish();
    try {
      installedVersion ??= await _installedVersion();
      final update = await _updater.checkForUpdate(installedVersion!);
      if (available?.version != update?.version ||
          available?.assetName != update?.assetName) {
        awaitingInstallPermission = false;
      }
      available = update;
    } on UpdateException catch (failure) {
      error = failure.message;
    } on Exception {
      error = 'Не удалось проверить обновления. Попробуйте ещё раз.';
    } finally {
      checking = false;
      _publish();
    }
  }

  Future<void> install() async {
    final update = available;
    if (update == null || checking || installing) return;
    installing = true;
    installerOpened = false;
    error = null;
    progress = 0;
    _publish();
    try {
      await _updater.downloadAndInstall(
        update,
        onProgress: (value) {
          progress = value;
          _publish();
        },
      );
      installerOpened = true;
      awaitingInstallPermission = false;
    } on UpdateException catch (failure) {
      awaitingInstallPermission = false;
      error = failure.message;
    } on PlatformException catch (failure) {
      awaitingInstallPermission = failure.code == 'install_permission_required';
      error = switch (failure.code) {
        'install_permission_required' =>
          'Разрешите установку из OxwaldPass в настройках Android, затем нажмите «Продолжить установку».',
        _ => 'Не удалось открыть установщик. Попробуйте ещё раз.',
      };
    } on Exception {
      awaitingInstallPermission = false;
      error =
          'Не удалось загрузить или открыть обновление. Попробуйте ещё раз.';
    } finally {
      installing = false;
      _publish();
    }
  }

  void _publish() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}

class UpdateCenter extends StatelessWidget {
  const UpdateCenter({super.key, required this.controller});

  final UpdateController controller;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: controller,
    builder: (context, _) {
      final update = controller.available;
      return Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: ListView(
            padding: context.oxDensity.pagePadding,
            children: [
              if (update != null)
                _ReleaseCard(controller: controller, update: update)
              else
                _InstalledCard(controller: controller),
              if (controller.error case final error?) ...[
                const SizedBox(height: OxwaldSpacing.s12),
                Semantics(
                  liveRegion: true,
                  child: Text(
                    error,
                    style: context.oxText.bodyMedium.copyWith(
                      color: context.oxColors.warnInk,
                    ),
                  ),
                ),
              ],
              if (controller.isSupported) ...[
                const SizedBox(height: OxwaldSpacing.s16),
                OxwaldButton(
                  label: 'Проверить обновления',
                  variant: OxwaldButtonVariant.tonal,
                  icon: Icons.refresh_rounded,
                  onPressed: controller.installing ? null : controller.check,
                  isLoading: controller.checking,
                ),
              ],
            ],
          ),
        ),
      );
    },
  );
}

class _InstalledCard extends StatelessWidget {
  const _InstalledCard({required this.controller});

  final UpdateController controller;

  @override
  Widget build(BuildContext context) => OxwaldGroupedList(
    children: [
      OxwaldListTile(
        title: 'OxwaldPass',
        subtitle: switch (controller) {
          UpdateController(checking: true) => 'Проверяем GitHub Releases…',
          UpdateController(isSupported: false) =>
            'Обновление из приложения доступно на Android, Windows и macOS.',
          UpdateController(error: null, installedVersion: final version?) =>
            'Установлена актуальная версия $version',
          _ =>
            controller.installedVersion == null
                ? null
                : 'Установлено ${controller.installedVersion}',
        },
        leading: const OxwaldIconTile(icon: Icons.shield_outlined),
      ),
    ],
  );
}

class _ReleaseCard extends StatelessWidget {
  const _ReleaseCard({required this.controller, required this.update});

  final UpdateController controller;
  final AvailableUpdate update;

  Future<void> _openRelease(BuildContext context) async {
    var opened = false;
    try {
      opened = await launchUrl(
        update.releasePage,
        mode: LaunchMode.externalApplication,
      );
    } on Exception {
      // The shell displays a single error for unavailable URI handlers.
    }
    if (!opened && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Не удалось открыть GitHub Releases.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final megabytes = (update.downloadBytes / (1024 * 1024))
        .toStringAsFixed(1)
        .replaceFirst('.', ',');
    final size = update.downloadBytes < 1024 * 1024
        ? '${(update.downloadBytes / 1024).ceil()} КБ'
        : '$megabytes МБ';
    final progress = (controller.progress * 100).round();
    return OxwaldCard(
      selected: true,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              const OxwaldAppIcon(icon: Icons.shield_outlined),
              const SizedBox(width: OxwaldSpacing.s12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('OxwaldPass', style: context.oxText.titleMedium),
                    Text(
                      'Установлено ${controller.installedVersion} · $size',
                      style: context.oxText.caption,
                    ),
                  ],
                ),
              ),
              OxwaldBadge(label: 'v${update.version}'),
            ],
          ),
          if (update.notes.trim().isNotEmpty) ...[
            const SizedBox(height: OxwaldSpacing.s12),
            Text(
              update.notes.trim(),
              style: context.oxText.bodyMedium,
              maxLines: 5,
              overflow: TextOverflow.ellipsis,
            ),
          ],
          const SizedBox(height: OxwaldSpacing.s8),
          TextButton(
            onPressed: () => _openRelease(context),
            child: Text(
              update.isDiskImage
                  ? 'Скачать DMG вручную на GitHub'
                  : 'Описание релиза на GitHub',
            ),
          ),
          if (controller.installing) ...[
            Text(
              progress < 100 ? 'Загрузка · $progress%' : 'Проверяем SHA-256…',
              style: context.oxText.caption,
            ),
            const SizedBox(height: OxwaldSpacing.s8),
            OxwaldProgressBar(
              value: controller.progress,
              label: 'Загрузка обновления',
              valueText: '$progress%',
            ),
          ] else if (controller.installerOpened)
            Semantics(
              liveRegion: true,
              child: Text(
                update.isDiskImage
                    ? 'SHA-256 совпадает. Закройте OxwaldPass и перетащите приложение из образа в «Программы».'
                    : 'SHA-256 совпадает. Завершите установку в системном окне.',
                style: context.oxText.bodyMedium.copyWith(
                  color: context.oxColors.okInk,
                ),
              ),
            )
          else
            Text(
              'Проверка SHA-256 перед установкой',
              style: context.oxText.caption,
            ),
          const SizedBox(height: OxwaldSpacing.s12),
          OxwaldButton(
            label: controller.installerOpened
                ? (update.isDiskImage
                      ? 'Открыть DMG снова'
                      : 'Открыть установщик снова')
                : controller.awaitingInstallPermission
                ? 'Продолжить установку'
                : update.isDiskImage
                ? 'Скачать и открыть DMG'
                : 'Обновить',
            icon: Icons.download_rounded,
            isLoading: controller.installing,
            expand: true,
            onPressed: controller.checking ? null : controller.install,
          ),
        ],
      ),
    );
  }
}

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';

import '../core/pass_api.dart';
import '../core/updates/companion_updater.dart';
import '../core/updates/release_updater.dart';
import 'hub_catalog.dart';
import 'hub_home.dart';
import 'update_center.dart';

enum HubDestination {
  home('Главная', Icons.home_outlined, Icons.home_rounded),
  pulse('Pulse', Icons.monitor_heart_outlined, Icons.monitor_heart_rounded),
  feed('Лента', Icons.notifications_outlined, Icons.notifications_rounded),
  devices('Устройства', Icons.devices_outlined, Icons.devices_rounded),
  me('Я', Icons.person_outline_rounded, Icons.person_rounded),
  admin(
    'Админка',
    Icons.admin_panel_settings_outlined,
    Icons.admin_panel_settings_rounded,
  );

  const HubDestination(this.label, this.icon, this.selectedIcon);

  final String label;
  final IconData icon;
  final IconData selectedIcon;
}

class HubShell extends StatefulWidget {
  const HubShell({
    super.key,
    required this.session,
    required this.catalog,
    required this.updater,
    required this.installedVersion,
    required this.onLogout,
    this.screens = const {},
    this.updatesRequest = 0,
    this.companionUpdater,
    this.bufferUpdater,
    this.foodUpdater,
    this.playerUpdater,
    this.feedBuilder,
    this.profileBuilder,
    this.onApproveSignIn,
    this.onOpenDropzone,
  });

  final PassSession session;
  final int updatesRequest;
  final HubCatalog catalog;
  final ReleaseUpdater updater;
  final Future<String> Function() installedVersion;
  final Future<void> Function() onLogout;
  final Map<HubDestination, WidgetBuilder> screens;
  final CompanionUpdater? companionUpdater;
  final CompanionUpdater? bufferUpdater;
  final CompanionUpdater? foodUpdater;
  final CompanionUpdater? playerUpdater;
  final Widget Function(BuildContext, VoidCallback openUpdates)? feedBuilder;
  final Widget Function(
    BuildContext,
    VoidCallback openUpdates,
    VoidCallback? openAdmin,
  )?
  profileBuilder;
  final VoidCallback? onApproveSignIn;
  final VoidCallback? onOpenDropzone;

  @override
  State<HubShell> createState() => _HubShellState();
}

class _HubShellState extends State<HubShell> {
  late final _updates = UpdateController(
    widget.updater,
    widget.installedVersion,
  );
  HubDestination _selected = HubDestination.home;
  late bool _updatesOpen = widget.updatesRequest > 0;

  @override
  void initState() {
    super.initState();
    unawaited(_updates.check());
  }

  @override
  void didUpdateWidget(covariant HubShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.updatesRequest > oldWidget.updatesRequest) {
      _updatesOpen = true;
      unawaited(_updates.check());
    }
  }

  @override
  void dispose() {
    _updates.dispose();
    super.dispose();
  }

  void _openUpdates() => setState(() => _updatesOpen = true);
  void _closeUpdates() => setState(() => _updatesOpen = false);

  void _select(HubDestination destination) {
    setState(() {
      _selected = destination;
      _updatesOpen = false;
    });
  }

  void _openAdmin(BuildContext context) {
    final builder = widget.screens[HubDestination.admin];
    if (builder == null) return;
    if (context.oxBreakpoint == OxwaldBreakpoint.expanded) {
      _select(HubDestination.admin);
      return;
    }

    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (context) => OxwaldScaffold(
          destinations: const [],
          selectedIndex: 0,
          onDestinationSelected: (_) {},
          titleWidget: _BackTitle(
            title: HubDestination.admin.label,
            onBack: () => Navigator.of(context).pop(),
          ),
          body: builder(context),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final expanded = context.oxBreakpoint == OxwaldBreakpoint.expanded;
    final adminAvailable =
        widget.session.isOwner &&
        widget.screens.containsKey(HubDestination.admin);
    final destinations = [
      HubDestination.home,
      for (final section in [
        HubDestination.pulse,
        HubDestination.feed,
        HubDestination.devices,
      ])
        if (widget.screens.containsKey(section) ||
            section == HubDestination.feed && widget.feedBuilder != null)
          section,
      HubDestination.me,
      if (adminAvailable && expanded) HubDestination.admin,
    ];
    final selected = destinations.contains(_selected)
        ? _selected
        : HubDestination.me;
    return PopScope(
      canPop: !_updatesOpen,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop && _updatesOpen) _closeUpdates();
      },
      child: OxwaldScaffold(
        destinations: [
          for (final destination in destinations)
            OxwaldNavDestination(
              label: destination.label,
              icon: destination.icon,
              selectedIcon: destination.selectedIcon,
            ),
        ],
        selectedIndex: destinations.indexOf(selected),
        onDestinationSelected: (index) => _select(destinations[index]),
        sidebarHeader: _HubBrand(showWordmark: expanded),
        titleWidget: _updatesOpen
            ? _BackTitle(title: 'Центр обновлений', onBack: _closeUpdates)
            : selected == HubDestination.home
            ? _Greeting(name: widget.session.displayName)
            : null,
        title: selected.label,
        headerActions: !_updatesOpen && selected == HubDestination.home
            ? [
                if (widget.onApproveSignIn case final approve?)
                  OxwaldIconButton(
                    icon: Icons.qr_code_scanner_rounded,
                    semanticLabel: 'Подтвердить вход',
                    tooltip: 'Подтвердить вход',
                    onPressed: approve,
                    bordered: true,
                  ),
              ]
            : null,
        body: _updatesOpen
            ? UpdateCenter(
                refreshRequest: widget.updatesRequest,
                controller: _updates,
                companion: widget.companionUpdater,
                buffer: widget.bufferUpdater,
                food: widget.foodUpdater,
                player: widget.playerUpdater,
              )
            : switch (selected) {
                HubDestination.home => HubHome(
                  catalog: widget.catalog,
                  openCompanionUpdates: _openUpdates,
                  companionAppIds: {
                    if (widget.companionUpdater != null) ibookAppId,
                    if (widget.bufferUpdater != null) bufferAppId,
                    if (widget.foodUpdater != null) foodAppId,
                    if (widget.playerUpdater != null) playerAppId,
                  },
                  updateBanner: Column(
                    children: [
                      if (widget.bufferUpdater case final updater?
                          when updater.opensDiskImage)
                        CompanionUpdatePanel(
                          updater: updater,
                          refreshRequest: widget.updatesRequest,
                        ),
                      ListenableBuilder(
                        listenable: _updates,
                        builder: (context, _) {
                          final update = _updates.available;
                          return update == null
                              ? const SizedBox.shrink()
                              : OxwaldUpdateBanner(
                                  version: update.version,
                                  message:
                                      'Доступно обновление OxwaldPass ${update.version}',
                                  actionLabel: 'Открыть',
                                  onUpdate: _openUpdates,
                                );
                        },
                      ),
                    ],
                  ),
                  quickActions: [
                    if (widget.onOpenDropzone case final openDropzone?)
                      OxwaldButton(
                        label: 'Открыть Dropzone',
                        icon: Icons.file_upload_outlined,
                        variant: OxwaldButtonVariant.tonal,
                        onPressed: openDropzone,
                      ),
                  ],
                ),
                HubDestination.me =>
                  widget.profileBuilder?.call(
                        context,
                        _openUpdates,
                        adminAvailable ? () => _openAdmin(context) : null,
                      ) ??
                      _ProfileSummary(
                        session: widget.session,
                        onOpenUpdates: _openUpdates,
                        onOpenAdmin: adminAvailable
                            ? () => _openAdmin(context)
                            : null,
                        onLogout: widget.onLogout,
                      ),
                HubDestination.feed =>
                  widget.feedBuilder?.call(context, _openUpdates) ??
                      widget.screens[HubDestination.feed]!(context),
                _ => widget.screens[selected]!(context),
              },
      ),
    );
  }
}

class _BackTitle extends StatelessWidget {
  const _BackTitle({required this.title, required this.onBack});

  final String title;
  final VoidCallback onBack;

  @override
  Widget build(BuildContext context) => Row(
    spacing: OxwaldSpacing.s8,
    children: [
      OxwaldIconButton(
        icon: Icons.arrow_back_rounded,
        semanticLabel: 'Назад',
        tooltip: 'Назад',
        onPressed: onBack,
        bordered: true,
      ),
      Flexible(child: Text(title, style: context.oxText.titleLarge)),
    ],
  );
}

class _Greeting extends StatelessWidget {
  const _Greeting({required this.name});

  final String name;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text('Добрый день,', style: context.oxText.bodySmall),
      Text(
        name.isEmpty ? 'OxwaldPass' : name,
        style: context.oxText.titleLarge,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
    ],
  );
}

class _HubBrand extends StatelessWidget {
  const _HubBrand({required this.showWordmark});

  final bool showWordmark;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    spacing: OxwaldSpacing.s8,
    children: [
      const OxwaldAppIcon(
        icon: Icons.shield_outlined,
        size: OxwaldAppIconSize.sm,
      ),
      if (showWordmark)
        DefaultTextStyle(
          style: context.oxText.titleMedium,
          child: const Text('OxwaldPass'),
        ),
    ],
  );
}

class _ProfileSummary extends StatelessWidget {
  const _ProfileSummary({
    required this.session,
    required this.onOpenUpdates,
    required this.onLogout,
    this.onOpenAdmin,
  });

  final PassSession session;
  final VoidCallback onOpenUpdates;
  final VoidCallback? onOpenAdmin;
  final Future<void> Function() onLogout;

  @override
  Widget build(BuildContext context) => ListView(
    padding: context.oxDensity.pagePadding,
    children: [
      OxwaldGroupedList(
        children: [
          OxwaldListTile(
            title: session.displayName,
            subtitle: session.email,
            leading: const OxwaldIconTile(icon: Icons.person_outline_rounded),
          ),
        ],
      ),
      const SizedBox(height: OxwaldSpacing.s16),
      OxwaldGroupedList(
        header: 'Приложения',
        children: [
          OxwaldListTile(
            title: 'Центр обновлений',
            leading: const OxwaldIconTile(icon: Icons.download_rounded),
            showChevron: true,
            onTap: onOpenUpdates,
          ),
        ],
      ),
      const SizedBox(height: OxwaldSpacing.s16),
      OxwaldGroupedList(
        children: [
          if (onOpenAdmin case final openAdmin?)
            OxwaldListTile(
              title: 'Админка владельца',
              leading: const OxwaldIconTile(
                icon: Icons.admin_panel_settings_outlined,
              ),
              showChevron: true,
              onTap: openAdmin,
            ),
          OxwaldListTile(
            title: 'Выйти',
            leading: const OxwaldIconTile(icon: Icons.logout_rounded),
            onTap: () async {
              try {
                await onLogout();
              } on Exception {
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    const SnackBar(
                      content: Text('Не удалось завершить сеанс.'),
                    ),
                  );
                }
              }
            },
          ),
        ],
      ),
    ],
  );
}

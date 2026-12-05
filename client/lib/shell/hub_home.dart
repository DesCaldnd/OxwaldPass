import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

import '../core/updates/companion_updater.dart';
import 'hub_catalog.dart';

class HubHome extends StatefulWidget {
  const HubHome({
    super.key,
    required this.catalog,
    this.updateBanner,
    this.openCompanionUpdates,
    this.companionAppIds = const {ibookAppId},
    this.quickActions = const [],
  });

  final HubCatalog catalog;
  final Widget? updateBanner;
  final VoidCallback? openCompanionUpdates;
  final Set<String> companionAppIds;
  final List<Widget> quickActions;

  @override
  State<HubHome> createState() => _HubHomeState();
}

class _HubHomeState extends State<HubHome> with WidgetsBindingObserver {
  late Future<List<CatalogApp>> _apps;
  late Future<List<ActivityCard>> _activity;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _load();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) setState(_load);
  }

  @override
  void didUpdateWidget(covariant HubHome oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.catalog != oldWidget.catalog) _load();
  }

  void _load() {
    _apps = widget.catalog.listApps();
    _activity = widget.catalog.listActivity();
  }

  Future<void> _launch(Future<bool> Function() action) async {
    var opened = false;
    try {
      opened = await action();
    } on Exception {
      // Report both platform errors and missing launch handlers in the hub.
    }
    if (!opened && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Не удалось открыть приложение.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final desktop = context.oxDensity.isDesktop;
    return RefreshIndicator(
      onRefresh: () async {
        setState(_load);
        // FutureBuilder renders errors and keeps refresh available.
        await Future.wait([
          _apps.then((_) {}, onError: (Object _) {}),
          _activity.then((_) {}, onError: (Object _) {}),
        ]);
      },
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: context.oxDensity.pagePadding,
        children: [
          if (desktop && widget.updateBanner != null) ...[
            widget.updateBanner!,
            const SizedBox(height: OxwaldSpacing.s16),
          ],
          _Heading(
            title: desktop ? 'Продолжить · со всех устройств' : 'Продолжить',
            trailing: OxwaldIconButton(
              icon: Icons.refresh_rounded,
              semanticLabel: 'Обновить Главную',
              tooltip: 'Обновить Главную',
              onPressed: () => setState(_load),
            ),
          ),
          FutureBuilder<List<CatalogApp>>(
            future: _apps,
            builder: (context, apps) => FutureBuilder<List<ActivityCard>>(
              future: _activity,
              builder: (context, snapshot) =>
                  _buildActivity(context, snapshot, apps.data ?? const []),
            ),
          ),
          const SizedBox(height: OxwaldSpacing.s16),
          FutureBuilder<List<CatalogApp>>(
            future: _apps,
            builder: (context, snapshot) => _buildApps(context, snapshot),
          ),
          if (widget.quickActions.isNotEmpty) ...[
            const SizedBox(height: OxwaldSpacing.s16),
            const _Heading(title: 'Быстрые действия'),
            Wrap(
              spacing: OxwaldSpacing.s8,
              runSpacing: OxwaldSpacing.s8,
              children: widget.quickActions,
            ),
          ],
          if (!desktop && widget.updateBanner != null) ...[
            const SizedBox(height: OxwaldSpacing.s16),
            widget.updateBanner!,
          ],
        ],
      ),
    );
  }

  Widget _buildActivity(
    BuildContext context,
    AsyncSnapshot<List<ActivityCard>> snapshot,
    List<CatalogApp> apps,
  ) {
    if (snapshot.connectionState == ConnectionState.waiting &&
        !snapshot.hasData) {
      return const _PendingSection();
    }
    if (snapshot.hasError) {
      return const _SectionMessage(message: 'Не удалось загрузить активность.');
    }
    final cards = snapshot.data ?? const [];
    if (cards.isEmpty) {
      return const _SectionMessage(message: 'Нет активных карточек.');
    }

    final appsById = {for (final app in apps) app.manifest.appId: app};
    return LayoutBuilder(
      builder: (context, constraints) {
        final desktop = context.oxDensity.isDesktop;
        final width = desktop
            ? ((constraints.maxWidth - 2 * OxwaldSpacing.s12) / 3).clamp(
                230.0,
                360.0,
              )
            : 220.0;
        final entries = [
          for (final card in cards)
            SizedBox(
              width: width,
              child: _ContinueCard(
                card: card,
                app: appsById[card.appId]?.manifest,
                onOpen: switch (appsById[card.appId]) {
                  (manifest: final app, installed: true, supported: _) =>
                    () => _launch(() => widget.catalog.openActivity(app, card)),
                  _ => null,
                },
              ),
            ),
        ];
        return desktop
            ? Wrap(
                spacing: OxwaldSpacing.s12,
                runSpacing: OxwaldSpacing.s12,
                children: entries,
              )
            : SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: OxwaldSpacing.s8,
                  children: entries,
                ),
              );
      },
    );
  }

  Widget _buildApps(
    BuildContext context,
    AsyncSnapshot<List<CatalogApp>> snapshot,
  ) {
    final apps = snapshot.data ?? const [];
    final installed = apps.where((app) => app.installed).length;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _Heading(
          title: context.oxDensity.isDesktop
              ? 'Приложения экосистемы'
              : 'Приложения',
          trailing: apps.isNotEmpty
              ? Text('Установлено: $installed', style: context.oxText.caption)
              : null,
        ),
        if (snapshot.connectionState == ConnectionState.waiting &&
            !snapshot.hasData)
          const _PendingSection()
        else if (snapshot.hasError)
          const _SectionMessage(message: 'Не удалось загрузить приложения.')
        else if (apps.isEmpty)
          const _SectionMessage(message: 'В каталоге пока нет приложений.')
        else
          LayoutBuilder(
            builder: (context, constraints) {
              final gap = OxwaldSpacing.s8;
              final columns = (constraints.maxWidth / 96).floor().clamp(2, 8);
              final cellWidth =
                  (constraints.maxWidth - gap * (columns - 1)) / columns;
              return Wrap(
                spacing: gap,
                runSpacing: gap,
                children: [
                  for (final app in apps)
                    SizedBox(
                      width: cellWidth,
                      child: _AppCell(
                        app: app,
                        onOpen: app.installed
                            ? () => _launch(
                                () => widget.catalog.openApp(app.manifest),
                              )
                            : app.supported &&
                                  widget.companionAppIds.contains(
                                    app.manifest.appId,
                                  )
                            ? widget.openCompanionUpdates
                            : null,
                      ),
                    ),
                ],
              );
            },
          ),
      ],
    );
  }
}

class _Heading extends StatelessWidget {
  const _Heading({required this.title, this.trailing});

  final String title;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(bottom: OxwaldSpacing.s8),
    child: Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      spacing: OxwaldSpacing.s8,
      children: [
        Expanded(child: Text(title, style: context.oxText.label)),
        ?trailing,
      ],
    ),
  );
}

class _ContinueCard extends StatelessWidget {
  const _ContinueCard({required this.card, this.app, this.onOpen});

  final ActivityCard card;
  final AppManifest? app;
  final VoidCallback? onOpen;

  @override
  Widget build(BuildContext context) => OxwaldCard(
    onTap: onOpen,
    padding: const EdgeInsets.all(OxwaldSpacing.s12),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          spacing: OxwaldSpacing.s8,
          children: [
            if (app case final app?)
              _ManifestIcon(app: app, size: OxwaldAppIconSize.sm)
            else
              const OxwaldAppIcon(
                icon: Icons.history_rounded,
                size: OxwaldAppIconSize.sm,
              ),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(app?.name ?? card.appId, style: context.oxText.caption),
                  Text(
                    card.title,
                    style: context.oxText.bodyMedium.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ],
              ),
            ),
          ],
        ),
        if (card.progress.isFinite && card.progress > 0) ...[
          const SizedBox(height: OxwaldSpacing.s8),
          OxwaldProgressBar(
            value: card.progress,
            color: app == null ? null : _manifestAccent(app!),
            label: 'Прогресс',
          ),
        ],
        if (card.subtitle.isNotEmpty) ...[
          const SizedBox(height: OxwaldSpacing.s8),
          Text(
            card.subtitle,
            style: context.oxText.caption,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ],
      ],
    ),
  );
}

class _AppCell extends StatelessWidget {
  const _AppCell({required this.app, required this.onOpen});

  final CatalogApp app;
  final VoidCallback? onOpen;

  @override
  Widget build(BuildContext context) => OxwaldCard(
    onTap: onOpen,
    padding: const EdgeInsets.symmetric(vertical: OxwaldSpacing.s8),
    child: Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        _ManifestIcon(app: app.manifest),
        const SizedBox(height: OxwaldSpacing.s4),
        Text(
          app.manifest.name.isEmpty ? app.manifest.appId : app.manifest.name,
          style: context.oxText.caption,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        if (!app.installed)
          Text(
            app.supported ? 'Не установлено' : 'Другая платформа',
            style: context.oxText.overline,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
      ],
    ),
  );
}

class _ManifestIcon extends StatelessWidget {
  const _ManifestIcon({required this.app, this.size = OxwaldAppIconSize.md});

  final AppManifest app;
  final OxwaldAppIconSize size;

  @override
  Widget build(BuildContext context) => OxwaldAppIcon(
    size: size,
    icon: Icons.apps_rounded,
    accentColor: _manifestAccent(app),
  );
}

Color? _manifestAccent(AppManifest app) {
  final hex = app.accentHex.replaceFirst('#', '');
  if (!RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(hex)) return null;
  return Color(0xff000000 | int.parse(hex, radix: 16));
}

class _PendingSection extends StatelessWidget {
  const _PendingSection();

  @override
  Widget build(BuildContext context) => const Padding(
    padding: EdgeInsets.all(OxwaldSpacing.s16),
    child: Center(child: CircularProgressIndicator()),
  );
}

class _SectionMessage extends StatelessWidget {
  const _SectionMessage({required this.message});

  final String message;

  @override
  Widget build(BuildContext context) =>
      OxwaldCard(child: Text(message, style: context.oxText.bodyMedium));
}

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import '../../core/pass_api.dart';
import 'pulse_data.dart';

class PulseScreen extends StatefulWidget {
  PulseScreen({super.key, required PassApi api})
    : source = GrpcPulseDataSource(api);

  const PulseScreen.withSource({super.key, required this.source});

  final PulseDataSource source;

  @override
  State<PulseScreen> createState() => _PulseScreenState();
}

class _PulseScreenState extends State<PulseScreen> {
  static const _personal = OxwaldContextItem(
    id: '',
    name: 'Личное',
    kind: OxwaldContextKind.personal,
  );

  late Future<proto.GetMyGroupsResponse> _groups;
  late Future<Map<String, proto.AppManifest>> _apps;
  late Future<proto.GetStorageUsageResponse> _quotas;
  late Future<_Dashboard> _dashboard;
  PulsePeriod _period = PulsePeriod.week;
  String _groupId = '';
  String _appId = '';

  @override
  void initState() {
    super.initState();
    _reload();
  }

  void _reload() {
    _groups = widget.source.groups();
    _apps = widget.source.apps().then(
      (items) => {for (final app in items) app.appId: app},
    );
    _quotas = widget.source.quotas();
    _dashboard = _loadDashboard();
  }

  Future<_Dashboard> _loadDashboard() async {
    final windows = _period.windows(DateTime.now());
    final groupId = _groupId;
    final all = PulseWindow(windows.first.start, windows.last.end);
    final usage = await widget.source.breakdown(all, groupId);
    final buckets = usage.isEmpty
        ? const <List<proto.AppUsageBreakdown>>[]
        : await Future.wait([
            for (final window in windows)
              widget.source.breakdown(window, groupId),
          ]);
    return _Dashboard(windows, usage, buckets);
  }

  void _changePeriod(PulsePeriod value) {
    if (_period == value) return;
    setState(() {
      _period = value;
      _dashboard = _loadDashboard();
    });
  }

  void _changeContext(OxwaldContextItem item) {
    if (_groupId == item.id) return;
    setState(() {
      _groupId = item.id;
      _appId = '';
      _dashboard = _loadDashboard();
    });
  }

  void _openWrapped(Map<String, proto.AppManifest> apps) {
    final groupId = _groupId;
    OxwaldAdaptiveModal.show<void>(
      context: context,
      title: 'Oxwald Wrapped',
      maxWidth: 620,
      builder: (_) =>
          _Wrapped(source: widget.source, groupId: groupId, apps: apps),
    );
  }

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<Map<String, proto.AppManifest>>(
      future: _apps,
      builder: (context, appsSnapshot) {
        final apps = appsSnapshot.data ?? const <String, proto.AppManifest>{};
        return ListView(
          padding: const EdgeInsets.all(OxwaldSpacing.s16),
          children: [
            Wrap(
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: OxwaldSpacing.s8,
              runSpacing: OxwaldSpacing.s8,
              children: [
                FutureBuilder<proto.GetMyGroupsResponse>(
                  future: _groups,
                  builder: (context, snapshot) {
                    final groups = snapshot.data;
                    return OxwaldContextSwitcher(
                      items: [
                        _personal,
                        if (groups != null && groups.hasFamily())
                          OxwaldContextItem(
                            id: groups.family.id,
                            name: groups.family.name,
                            kind: OxwaldContextKind.family,
                            memberCount: groups.family.members.length,
                          ),
                        for (final team
                            in groups?.teams ?? const <proto.Team>[])
                          OxwaldContextItem(
                            id: team.id,
                            name: team.name,
                            kind: OxwaldContextKind.team,
                            memberCount: team.members.length,
                          ),
                      ],
                      selectedId: _groupId,
                      onSelected: _changeContext,
                      compact: true,
                      modalTitle: 'Контекст Pulse',
                    );
                  },
                ),
                OxwaldButton(
                  label: 'Wrapped',
                  icon: Icons.auto_awesome_outlined,
                  variant: OxwaldButtonVariant.tonal,
                  onPressed: () => _openWrapped(apps),
                ),
                OxwaldIconButton(
                  icon: Icons.refresh,
                  semanticLabel: 'Обновить Pulse',
                  onPressed: () => setState(_reload),
                ),
              ],
            ),
            const SizedBox(height: OxwaldSpacing.s12),
            Wrap(
              spacing: OxwaldSpacing.s8,
              runSpacing: OxwaldSpacing.s8,
              children: [
                for (final period in PulsePeriod.values)
                  OxwaldChip(
                    label: period.label,
                    selected: _period == period,
                    onTap: () => _changePeriod(period),
                  ),
              ],
            ),
            const SizedBox(height: OxwaldSpacing.s12),
            FutureBuilder<_Dashboard>(
              future: _dashboard,
              builder: (context, snapshot) {
                if (snapshot.connectionState != ConnectionState.done) {
                  return const Center(child: CircularProgressIndicator());
                }
                if (snapshot.hasError) {
                  return OxwaldEmptyState(
                    icon: Icons.cloud_off_outlined,
                    title: 'Не удалось загрузить Pulse',
                    action: OxwaldButton(
                      label: 'Повторить',
                      onPressed: () => setState(_reload),
                    ),
                  );
                }
                return _buildDashboard(snapshot.requireData, apps);
              },
            ),
            const SizedBox(height: OxwaldSpacing.s16),
            FutureBuilder<proto.GetStorageUsageResponse>(
              future: _quotas,
              builder: (context, snapshot) => snapshot.data == null
                  ? const SizedBox.shrink()
                  : _QuotaCard(response: snapshot.requireData, apps: apps),
            ),
          ],
        );
      },
    );
  }

  Widget _buildDashboard(_Dashboard data, Map<String, proto.AppManifest> apps) {
    if (data.apps.isEmpty) {
      return const OxwaldEmptyState(
        icon: Icons.monitor_heart_outlined,
        title: 'За этот период активности нет',
      );
    }
    final selected = data.apps.any((value) => value.appId == _appId)
        ? _appId
        : '';
    final visible = data.apps
        .where((app) => selected.isEmpty || app.appId == selected)
        .toList();
    final duration = visible.fold(
      0.0,
      (total, app) => total + app.totalDurationSec,
    );
    final events = visible.fold(
      0,
      (total, app) => total + app.totalEvents.toInt(),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: OxwaldSpacing.s12,
      children: [
        if (data.apps.length > 1)
          Wrap(
            spacing: OxwaldSpacing.s8,
            runSpacing: OxwaldSpacing.s8,
            children: [
              OxwaldChip(
                label: 'Все приложения',
                selected: selected.isEmpty,
                onTap: () => setState(() => _appId = ''),
              ),
              for (final app in data.apps)
                OxwaldChip(
                  label: _appName(app.appId, apps),
                  selected: selected == app.appId,
                  onTap: () => setState(() => _appId = app.appId),
                ),
            ],
          ),
        Row(
          spacing: OxwaldSpacing.s8,
          children: [
            Expanded(
              child: OxwaldMetricTile(label: 'События', value: '$events'),
            ),
            Expanded(
              child: OxwaldMetricTile(
                label: 'В приложениях',
                value: _duration(duration),
              ),
            ),
          ],
        ),
        _Chart(period: _period, data: data, visible: visible, apps: apps),
        for (final app in visible)
          _AppMetrics(app: app, manifest: apps[app.appId]),
      ],
    );
  }
}

class _Dashboard {
  const _Dashboard(this.windows, this.apps, this.buckets);

  final List<PulseWindow> windows;
  final List<proto.AppUsageBreakdown> apps;
  final List<List<proto.AppUsageBreakdown>> buckets;
}

class _Chart extends StatelessWidget {
  const _Chart({
    required this.period,
    required this.data,
    required this.visible,
    required this.apps,
  });

  final PulsePeriod period;
  final _Dashboard data;
  final List<proto.AppUsageBreakdown> visible;
  final Map<String, proto.AppManifest> apps;

  @override
  Widget build(BuildContext context) {
    final duration = visible.any((app) => app.totalDurationSec > 0);
    final series = visible.map((app) => app.appId).toList();
    final counts = [
      for (final bucket in data.buckets)
        {
          for (final app in bucket)
            app.appId: duration
                ? app.totalDurationSec / 3600
                : app.totalEvents.toDouble(),
        },
    ];
    final palette = [
      context.oxAccent.accent,
      context.oxColors.info,
      context.oxColors.warn,
      context.oxColors.ok,
    ];
    return OxwaldCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: OxwaldSpacing.s12,
        children: [
          Text(
            duration ? 'Активность, часы' : 'Активность, события',
            style: context.oxText.titleSmall,
          ),
          OxwaldStackedBarChart(
            height: 155,
            series: [
              for (final (index, id) in series.indexed)
                OxwaldBarSeries(
                  label: _appName(id, apps),
                  color: _appColor(
                    apps[id]?.accentHex,
                    palette[index % palette.length],
                  ),
                ),
            ],
            groups: [
              for (final (index, values) in counts.indexed)
                OxwaldBarGroup(
                  label: period == PulsePeriod.year
                      ? '${data.windows[index].start.month}'
                      : '${data.windows[index].start.day}',
                  values: [for (final id in series) values[id] ?? 0],
                ),
            ],
          ),
        ],
      ),
    );
  }
}

class _AppMetrics extends StatelessWidget {
  const _AppMetrics({required this.app, required this.manifest});

  final proto.AppUsageBreakdown app;
  final proto.AppManifest? manifest;

  @override
  Widget build(BuildContext context) {
    final spec = manifest?.pulseViewSpec;
    final metrics = {for (final value in app.metrics) value.metricKey: value};
    final primary = [
      for (final display
          in spec?.primaryMetrics ?? const <proto.PulseMetricDisplay>[])
        if (metrics[display.metricKey] case final metric?)
          '${display.title.isEmpty ? display.metricKey : display.title} · ${_metricValue(metric, display.unit)}',
    ];
    return OxwaldCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: OxwaldSpacing.s8,
        children: [
          Text(
            manifest?.name.isNotEmpty == true ? manifest!.name : app.appId,
            style: context.oxText.titleSmall,
          ),
          if (primary.isEmpty)
            Text('${app.totalEvents} событий', style: context.oxText.bodySmall)
          else
            for (final metric in primary)
              Text(metric, style: context.oxText.bodySmall),
        ],
      ),
    );
  }
}

class _QuotaCard extends StatelessWidget {
  const _QuotaCard({required this.response, required this.apps});

  final proto.GetStorageUsageResponse response;
  final Map<String, proto.AppManifest> apps;

  @override
  Widget build(BuildContext context) {
    final quotas = [
      if (response.hasPerUser()) ('Аккаунт', response.perUser),
      if (response.hasGlobal()) ('Сервер', response.global),
      for (final quota in response.perApp)
        (_appName(quota.scopeId, apps), quota),
    ];
    if (quotas.isEmpty) return const SizedBox.shrink();
    return OxwaldCard(
      variant: OxwaldCardVariant.inset,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: OxwaldSpacing.s8,
        children: [
          Text('Квоты Pulse', style: context.oxText.titleSmall),
          for (final (name, quota) in quotas)
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: OxwaldSpacing.s4,
              children: [
                Text(
                  '$name · ${_bytes(quota.usedBytes.toDouble())} / ${_bytes(quota.limitBytes.toDouble())}',
                  style: context.oxText.bodySmall,
                ),
                LinearProgressIndicator(
                  value: quota.usageRatio.isFinite
                      ? quota.usageRatio.clamp(0, 1).toDouble()
                      : 0,
                  color: context.oxAccent.accent,
                  backgroundColor: context.oxColors.divider,
                ),
              ],
            ),
        ],
      ),
    );
  }
}

class _Wrapped extends StatefulWidget {
  const _Wrapped({
    required this.source,
    required this.groupId,
    required this.apps,
  });

  final PulseDataSource source;
  final String groupId;
  final Map<String, proto.AppManifest> apps;

  @override
  State<_Wrapped> createState() => _WrappedState();
}

class _WrappedState extends State<_Wrapped> {
  final _currentYear = DateTime.now().toUtc().year;
  late int _year = _currentYear;
  late Future<proto.QueryWrappedResponse> _result = _load();

  Future<proto.QueryWrappedResponse> _load() =>
      widget.source.wrapped(_year, widget.groupId);

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: OxwaldSpacing.s12,
      children: [
        Wrap(
          spacing: OxwaldSpacing.s8,
          children: [
            for (final year in [_currentYear, _currentYear - 1])
              OxwaldChip(
                label: '$year',
                selected: year == _year,
                onTap: () => setState(() {
                  _year = year;
                  _result = _load();
                }),
              ),
          ],
        ),
        FutureBuilder<proto.QueryWrappedResponse>(
          future: _result,
          builder: (context, snapshot) {
            if (snapshot.connectionState != ConnectionState.done) {
              return const Center(child: CircularProgressIndicator());
            }
            if (snapshot.hasError) {
              return OxwaldEmptyState(
                icon: Icons.cloud_off_outlined,
                title: 'Не удалось загрузить итоги',
                compact: true,
                action: OxwaldButton(
                  label: 'Повторить',
                  onPressed: () => setState(() {
                    _result = _load();
                  }),
                ),
              );
            }
            final result = snapshot.requireData;
            if (result.highlights.isEmpty && result.topApps.isEmpty) {
              return const OxwaldEmptyState(
                icon: Icons.auto_awesome_outlined,
                title: 'За этот год пока нет итогов',
                compact: true,
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: OxwaldSpacing.s8,
              children: [
                for (final highlight in result.highlights)
                  OxwaldMetricTile(
                    label: _appName(highlight.appId, widget.apps),
                    value: highlight.title,
                    subtitle: highlight.subtitle,
                  ),
                for (final app in result.topApps)
                  _AppMetrics(app: app, manifest: widget.apps[app.appId]),
              ],
            );
          },
        ),
      ],
    );
  }
}

String _appName(String id, Map<String, proto.AppManifest> apps) {
  final label = apps[id]?.name;
  return label == null || label.isEmpty ? id : label;
}

Color _appColor(String? hex, Color fallback) {
  if (hex == null || !RegExp(r'^#?[a-fA-F0-9]{6}$').hasMatch(hex)) {
    return fallback;
  }
  return Color(0xff000000 | int.parse(hex.replaceFirst('#', ''), radix: 16));
}

String _duration(double seconds) {
  if (!seconds.isFinite || seconds <= 0) return '0 мин';
  final minutes = (seconds / 60).round();
  if (minutes < 60) return '$minutes мин';
  return '${minutes ~/ 60} ч ${minutes % 60} мин';
}

String _bytes(double bytes) {
  if (bytes >= 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(1)} ГБ';
  }
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} МБ';
}

String _metricValue(proto.MetricAggregate metric, String unit) {
  return switch (metric.kind) {
    proto.MetricKind.METRIC_KIND_DURATION_SEC => _duration(metric.sum),
    proto.MetricKind.METRIC_KIND_BYTES => _bytes(metric.sum),
    proto.MetricKind.METRIC_KIND_LABEL => metric.topLabel,
    proto.MetricKind.METRIC_KIND_RATIO =>
      '${metric.avg.toStringAsFixed(2)} $unit'.trim(),
    _ => '${metric.sum.toStringAsFixed(0)} $unit'.trim(),
  };
}

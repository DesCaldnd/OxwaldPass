import 'dart:async';

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import '../../core/pass_api.dart';
import '../../core/updates/companion_updater.dart';
import 'feed_data.dart';
import 'rule_editor.dart';

class FeedScreen extends StatefulWidget {
  FeedScreen({super.key, required PassApi api, this.openUpdates})
    : source = GrpcFeedDataSource(api);

  const FeedScreen.withSource({
    super.key,
    required this.source,
    this.openUpdates,
  });

  final FeedDataSource source;
  final VoidCallback? openUpdates;

  @override
  State<FeedScreen> createState() => _FeedScreenState();
}

enum _FeedTab { notifications, rules }

class _FeedScreenState extends State<FeedScreen> {
  static final _updateNoticeKey = RegExp(
    r'^app-release:oxwald\.ibook:android:[0-9]+\.[0-9]+\.[0-9]+$',
  );
  final _notifications = <String, proto.Notification>{};
  final _locallyRead = <String>{};
  final _busy = <String>{};
  StreamSubscription<proto.Notification>? _subscription;
  Timer? _retry;
  DateTime? _lastReceived;
  bool _disconnected = false;
  bool _bulkReadPending = false;
  late Future<List<proto.AppManifest>> _apps;
  late Future<List<proto.AutomationRule>> _rules;
  var _tab = _FeedTab.notifications;
  var _appId = '';

  @override
  void initState() {
    super.initState();
    _apps = widget.source.apps();
    _rules = widget.source.rules();
    _subscribe();
  }

  @override
  void dispose() {
    _retry?.cancel();
    unawaited(_subscription?.cancel());
    super.dispose();
  }

  void _subscribe() {
    _retry?.cancel();
    unawaited(_subscription?.cancel());
    if (_disconnected) setState(() => _disconnected = false);
    _subscription = widget.source
        .notifications(
          _lastReceived ??
              DateTime.now().toUtc().subtract(const Duration(days: 30)),
        )
        .listen(
          _received,
          onError: (Object _) => _connectionLost(),
          onDone: _connectionLost,
          cancelOnError: true,
        );
  }

  void _received(proto.Notification notification) {
    if (!mounted || notification.notificationId.isEmpty) return;
    final timestamp = notification.createdAt.toDateTime();
    if (_lastReceived == null || timestamp.isAfter(_lastReceived!)) {
      _lastReceived = timestamp;
    }
    setState(() {
      _disconnected = false;
      _notifications[notification.notificationId] = notification;
    });
  }

  void _connectionLost() {
    if (!mounted) return;
    setState(() => _disconnected = true);
    _retry?.cancel();
    _retry = Timer(const Duration(seconds: 5), _subscribe);
  }

  bool _read(proto.Notification notice) =>
      notice.read || _locallyRead.contains(notice.notificationId);

  Future<void> _readAll() async {
    if (_bulkReadPending) return;
    final ids = _notifications.values
        .where((notice) => !_read(notice))
        .map((notice) => notice.notificationId)
        .toList();
    if (ids.isEmpty) return;
    setState(() => _bulkReadPending = true);
    try {
      await widget.source.markRead(ids);
      if (mounted) setState(() => _locallyRead.addAll(ids));
    } catch (_) {
      _showMessage('Не удалось отметить уведомления прочитанными.');
    } finally {
      if (mounted) setState(() => _bulkReadPending = false);
    }
  }

  Future<void> _openNotice(proto.Notification notice, proto.AppManifest? app) =>
      _runNotice(notice, () async {
        await widget.source.markRead([notice.notificationId]);
        if (!mounted) return;
        setState(() => _locallyRead.add(notice.notificationId));
        if (_isUpdateNotice(notice)) {
          widget.openUpdates?.call();
          return;
        }
        if (app != null && notice.deepLink.isNotEmpty) {
          if (!await widget.source.open(app, notice.deepLink)) {
            _showMessage('Не удалось открыть приложение.');
          }
        }
      });

  bool _isUpdateNotice(proto.Notification notice) =>
      widget.openUpdates != null &&
      notice.appId == ibookAppId &&
      notice.deepLink.isEmpty &&
      notice.actionButtons.isEmpty &&
      _updateNoticeKey.hasMatch(notice.collapseKey);

  Future<void> _execute(
    proto.Notification notice,
    proto.NotificationActionButton button,
    proto.AppManifest? app,
  ) => _runNotice(notice, () async {
    if (!await widget.source.execute(notice.notificationId, button.id)) {
      _showMessage('Сервер отклонил действие.');
      return;
    }
    if (mounted) setState(() => _locallyRead.add(notice.notificationId));
    if (app != null) {
      final link = notificationActionLink(app, button);
      if (link != null && !await widget.source.open(app, link)) {
        _showMessage('Не удалось открыть приложение.');
      }
    }
  });

  Future<void> _runNotice(
    proto.Notification notice,
    Future<void> Function() task,
  ) async {
    final id = notice.notificationId;
    if (_busy.contains(id)) return;
    setState(() => _busy.add(id));
    try {
      await task();
    } catch (_) {
      _showMessage('Не удалось выполнить действие уведомления.');
    } finally {
      if (mounted) setState(() => _busy.remove(id));
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(SnackBar(content: Text(message)));
  }

  void _reloadRules() {
    final rules = widget.source.rules();
    setState(() {
      _rules = rules;
    });
  }

  Future<void> _editRule(
    List<proto.AppManifest> apps, [
    proto.AutomationRule? rule,
  ]) async {
    final saved = await OxwaldAdaptiveModal.show<proto.AutomationRule>(
      context: context,
      title: rule == null ? 'Новое правило' : 'Редактировать правило',
      maxWidth: 580,
      builder: (_) =>
          RuleEditor(apps: apps, original: rule, save: widget.source.saveRule),
    );
    if (mounted && saved != null) {
      _reloadRules();
    }
  }

  Future<void> _toggleRule(proto.AutomationRule rule, bool enabled) async {
    final key = rule.ruleId;
    if (_busy.contains(key)) return;
    setState(() => _busy.add(key));
    try {
      await widget.source.saveRule(
        proto.AutomationRule(
          ruleId: key,
          name: rule.name,
          enabled: enabled,
          sourceAppId: rule.sourceAppId,
          eventType: rule.eventType,
          filterExpr: rule.filterExpr,
          targetAppId: rule.targetAppId,
          actionId: rule.actionId,
          payloadTemplateJson: rule.payloadTemplateJson,
        ),
      );
      if (mounted) _reloadRules();
    } catch (_) {
      _showMessage('Не удалось изменить правило.');
    } finally {
      if (mounted) setState(() => _busy.remove(key));
    }
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<List<proto.AppManifest>>(
    future: _apps,
    builder: (context, appsSnapshot) {
      final apps = appsSnapshot.data ?? const <proto.AppManifest>[];
      final catalog = {for (final app in apps) app.appId: app};
      return FutureBuilder<List<proto.AutomationRule>>(
        future: _rules,
        builder: (context, rulesSnapshot) {
          final unread = _notifications.values
              .where((notice) => !_read(notice))
              .length;
          final rules = rulesSnapshot.data ?? const <proto.AutomationRule>[];
          final showRules = _tab == _FeedTab.rules;
          return ListView(
            padding: const EdgeInsets.all(OxwaldSpacing.s16),
            children: [
              Wrap(
                spacing: OxwaldSpacing.s8,
                runSpacing: OxwaldSpacing.s8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  OxwaldSegmentedControl<_FeedTab>(
                    segments: [
                      OxwaldSegment(
                        value: _FeedTab.notifications,
                        label: unread == 0
                            ? 'Уведомления'
                            : 'Уведомления · $unread',
                      ),
                      OxwaldSegment(
                        value: _FeedTab.rules,
                        label: rules.isEmpty
                            ? 'Автоматизации'
                            : 'Автоматизации · ${rules.length}',
                      ),
                    ],
                    selected: _tab,
                    onChanged: (value) => setState(() => _tab = value),
                  ),
                  if (showRules)
                    OxwaldButton(
                      label: 'Новое правило',
                      icon: Icons.add,
                      onPressed: apps.isNotEmpty ? () => _editRule(apps) : null,
                    )
                  else
                    OxwaldButton(
                      label: 'Прочитать всё',
                      variant: OxwaldButtonVariant.tonal,
                      onPressed: unread > 0 && !_bulkReadPending
                          ? _readAll
                          : null,
                    ),
                ],
              ),
              const SizedBox(height: OxwaldSpacing.s12),
              if (!showRules)
                ..._buildNotifications(catalog)
              else if (rulesSnapshot.connectionState != ConnectionState.done)
                const Center(child: CircularProgressIndicator())
              else if (rulesSnapshot.hasError)
                OxwaldEmptyState(
                  icon: Icons.cloud_off_outlined,
                  title: 'Не удалось загрузить правила',
                  action: OxwaldButton(
                    label: 'Повторить',
                    onPressed: _reloadRules,
                  ),
                )
              else if (rules.isEmpty)
                const OxwaldEmptyState(
                  icon: Icons.bolt_outlined,
                  title: 'Правил пока нет',
                  description:
                      'Выберите событие и действие из приложений экосистемы.',
                )
              else
                for (final rule in rules)
                  Padding(
                    padding: const EdgeInsets.only(bottom: OxwaldSpacing.s8),
                    child: OxwaldCard(
                      onTap: apps.isEmpty ? null : () => _editRule(apps, rule),
                      child: Row(
                        spacing: OxwaldSpacing.s12,
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  rule.name.isEmpty
                                      ? '${_name(rule.sourceAppId, catalog)} → ${_name(rule.targetAppId, catalog)}'
                                      : rule.name,
                                  style: context.oxText.titleSmall,
                                ),
                                Text(
                                  '${rule.eventType} → ${rule.actionId}',
                                  style: context.oxText.bodySmall,
                                ),
                              ],
                            ),
                          ),
                          OxwaldSwitch(
                            value: rule.enabled,
                            semanticLabel: 'Включить правило ${rule.name}',
                            onChanged: _busy.contains(rule.ruleId)
                                ? null
                                : (enabled) => _toggleRule(rule, enabled),
                          ),
                        ],
                      ),
                    ),
                  ),
            ],
          );
        },
      );
    },
  );

  List<Widget> _buildNotifications(Map<String, proto.AppManifest> apps) {
    final appIds =
        _notifications.values.map((item) => item.appId).toSet().toList()
          ..sort();
    final notices =
        _notifications.values
            .where((notice) => _appId.isEmpty || _appId == notice.appId)
            .toList()
          ..sort(
            (first, second) => second.createdAt.toDateTime().compareTo(
              first.createdAt.toDateTime(),
            ),
          );
    return [
      if (_disconnected)
        Padding(
          padding: const EdgeInsets.only(bottom: OxwaldSpacing.s8),
          child: OxwaldCard(
            variant: OxwaldCardVariant.inset,
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    'Соединение с лентой прервано',
                    style: context.oxText.bodySmall,
                  ),
                ),
                OxwaldButton(label: 'Повторить', onPressed: _subscribe),
              ],
            ),
          ),
        ),
      if (appIds.isNotEmpty)
        Padding(
          padding: const EdgeInsets.only(bottom: OxwaldSpacing.s12),
          child: Wrap(
            spacing: OxwaldSpacing.s8,
            runSpacing: OxwaldSpacing.s8,
            children: [
              OxwaldChip(
                label: 'Все',
                selected: _appId.isEmpty,
                onTap: () => setState(() => _appId = ''),
              ),
              for (final id in appIds)
                OxwaldChip(
                  label: _name(id, apps),
                  selected: _appId == id,
                  onTap: () => setState(() => _appId = id),
                ),
            ],
          ),
        ),
      if (notices.isEmpty && !_disconnected)
        const OxwaldEmptyState(
          icon: Icons.notifications_none_outlined,
          title: 'Уведомлений пока нет',
        ),
      for (final notice in notices)
        Padding(
          padding: const EdgeInsets.only(bottom: OxwaldSpacing.s8),
          child: _NoticeCard(
            notice: notice,
            appName: _name(notice.appId, apps),
            read: _read(notice),
            busy: _busy.contains(notice.notificationId),
            opensUpdates: _isUpdateNotice(notice),
            onOpen: () => _openNotice(notice, apps[notice.appId]),
            onAction: (button) => _execute(
              notice,
              button,
              apps[button.targetAppId.isEmpty
                  ? notice.appId
                  : button.targetAppId],
            ),
          ),
        ),
    ];
  }
}

class _NoticeCard extends StatelessWidget {
  const _NoticeCard({
    required this.notice,
    required this.appName,
    required this.read,
    required this.busy,
    required this.opensUpdates,
    required this.onOpen,
    required this.onAction,
  });

  final proto.Notification notice;
  final String appName;
  final bool read;
  final bool busy;
  final bool opensUpdates;
  final VoidCallback onOpen;
  final ValueChanged<proto.NotificationActionButton> onAction;

  @override
  Widget build(BuildContext context) {
    final time = notice.createdAt.toDateTime().toLocal();
    final formats = MaterialLocalizations.of(context);
    final urgent =
        notice.priority ==
        proto.NotificationPriority.NOTIFICATION_PRIORITY_URGENT;
    return OxwaldCard(
      variant: read ? OxwaldCardVariant.inset : OxwaldCardVariant.filled,
      onTap: busy || (read && notice.deepLink.isEmpty && !opensUpdates)
          ? null
          : onOpen,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: OxwaldSpacing.s8,
        children: [
          Row(
            spacing: OxwaldSpacing.s8,
            children: [
              Icon(
                urgent ? Icons.priority_high : Icons.notifications_none,
                size: 18,
                color: urgent ? context.oxColors.warn : context.oxAccent.accent,
              ),
              Expanded(child: Text(appName, style: context.oxText.label)),
              if (notice.hasCreatedAt())
                Text(
                  '${formats.formatShortDate(time)} · ${formats.formatTimeOfDay(TimeOfDay.fromDateTime(time))}',
                  style: context.oxText.caption,
                ),
            ],
          ),
          Text(notice.title, style: context.oxText.titleSmall),
          if (notice.body.isNotEmpty)
            Text(notice.body, style: context.oxText.bodySmall),
          if (notice.actionButtons.isNotEmpty ||
              notice.deepLink.isNotEmpty ||
              opensUpdates)
            Wrap(
              spacing: OxwaldSpacing.s8,
              runSpacing: OxwaldSpacing.s8,
              children: [
                for (final button in notice.actionButtons)
                  if (button.id.isNotEmpty)
                    OxwaldButton(
                      label: button.label.isEmpty ? 'Выполнить' : button.label,
                      variant: OxwaldButtonVariant.tonal,
                      onPressed: busy ? null : () => onAction(button),
                    ),
                if (notice.deepLink.isNotEmpty)
                  OxwaldButton(
                    label: 'Открыть',
                    onPressed: busy ? null : onOpen,
                  ),
                if (opensUpdates)
                  OxwaldButton(
                    label: 'Центр обновлений',
                    onPressed: busy ? null : onOpen,
                  ),
              ],
            ),
        ],
      ),
    );
  }
}

String _name(String id, Map<String, proto.AppManifest> apps) {
  final name = apps[id]?.name;
  return name == null || name.isEmpty ? id : name;
}

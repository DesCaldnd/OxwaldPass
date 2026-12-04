import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

typedef _AppItem = ({String appId, String id});

class RuleEditor extends StatefulWidget {
  const RuleEditor({
    super.key,
    required this.apps,
    required this.original,
    required this.save,
  });

  final List<proto.AppManifest> apps;
  final proto.AutomationRule? original;
  final Future<proto.AutomationRule> Function(proto.AutomationRule) save;

  @override
  State<RuleEditor> createState() => _RuleEditorState();
}

class _RuleEditorState extends State<RuleEditor> {
  late final _name = TextEditingController(text: widget.original?.name);
  late final _filter = TextEditingController(text: widget.original?.filterExpr);
  late final _payload = TextEditingController(
    text: widget.original?.payloadTemplateJson,
  );
  late final _events = <_AppItem, String>{
    for (final app in widget.apps)
      for (final event in app.emittedEvents)
        if (event.eventType.isNotEmpty)
          (appId: app.appId, id: event.eventType):
              '${_appName(app)} · ${event.eventType}',
  };
  late final _actions = <_AppItem, String>{
    for (final app in widget.apps)
      for (final action in app.supportedActions)
        if (action.actionId.isNotEmpty)
          (
            appId: app.appId,
            id: action.actionId,
          ): '${_appName(app)} · ${action.title.isEmpty ? action.actionId : action.title}',
  };

  late _AppItem? _event;
  late _AppItem? _action;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    final rule = widget.original;
    final event = rule == null
        ? null
        : (appId: rule.sourceAppId, id: rule.eventType);
    final action = rule == null
        ? null
        : (appId: rule.targetAppId, id: rule.actionId);
    _event = _events.containsKey(event) ? event : null;
    _action = _actions.containsKey(action) ? action : null;
  }

  @override
  void dispose() {
    _name.dispose();
    _filter.dispose();
    _payload.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final event = _event;
    final action = _action;
    if (event == null || action == null || _saving) return;
    final filter = _filter.text.trim();
    final payload = _payload.text.trim();
    if (filter.isNotEmpty && !_validFilter(filter)) {
      setState(() => _error = 'Фильтр должен иметь вид ключ=значение.');
      return;
    }
    if (payload.isNotEmpty && !_validPayload(payload)) {
      setState(() => _error = 'Шаблон действия должен быть объектом JSON.');
      return;
    }
    setState(() {
      _error = null;
      _saving = true;
    });
    try {
      final result = await widget.save(
        proto.AutomationRule(
          ruleId: widget.original?.ruleId,
          name: _name.text.trim(),
          enabled: widget.original?.enabled ?? true,
          sourceAppId: event.appId,
          eventType: event.id,
          filterExpr: filter,
          targetAppId: action.appId,
          actionId: action.id,
          payloadTemplateJson: payload,
        ),
      );
      if (mounted) Navigator.of(context).pop(result);
    } catch (_) {
      if (mounted) {
        setState(() {
          _saving = false;
          _error = 'Не удалось сохранить правило.';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: OxwaldSpacing.s12,
    children: [
      if (_events.isEmpty || _actions.isEmpty)
        const OxwaldEmptyState(
          icon: Icons.bolt_outlined,
          title: 'Нет доступных событий или действий',
          description: 'Они появятся после регистрации приложений в каталоге.',
          compact: true,
        )
      else ...[
        OxwaldTextField(
          label: 'Название',
          controller: _name,
          enabled: !_saving,
        ),
        _RulePicker(
          label: 'Когда',
          items: _events,
          value: _event,
          onChanged: _saving ? null : (value) => setState(() => _event = value),
        ),
        _RulePicker(
          label: 'Выполнить',
          items: _actions,
          value: _action,
          onChanged: _saving
              ? null
              : (value) => setState(() => _action = value),
        ),
        OxwaldTextField(
          label: 'Фильтр события',
          hintText: 'ключ=значение',
          controller: _filter,
          enabled: !_saving,
        ),
        OxwaldTextField(
          label: 'Шаблон действия (JSON)',
          hintText: '{}',
          controller: _payload,
          enabled: !_saving,
          maxLines: 3,
          mono: true,
        ),
        if (_error case final message?)
          Text(
            message,
            style: context.oxText.bodySmall.copyWith(
              color: context.oxColors.danger,
            ),
          ),
        OxwaldButton(
          label: _saving ? 'Сохранение…' : 'Сохранить правило',
          icon: Icons.bolt_outlined,
          onPressed: _saving || _event == null || _action == null
              ? null
              : _save,
        ),
      ],
    ],
  );
}

class _RulePicker extends StatelessWidget {
  const _RulePicker({
    required this.label,
    required this.items,
    required this.value,
    required this.onChanged,
  });

  final String label;
  final Map<_AppItem, String> items;
  final _AppItem? value;
  final ValueChanged<_AppItem?>? onChanged;

  @override
  Widget build(BuildContext context) => DropdownButtonFormField<_AppItem>(
    decoration: InputDecoration(labelText: label),
    initialValue: value,
    isExpanded: true,
    items: [
      for (final entry in items.entries)
        DropdownMenuItem(
          value: entry.key,
          child: Text(entry.value, overflow: TextOverflow.ellipsis),
        ),
    ],
    onChanged: onChanged,
  );
}

String _appName(proto.AppManifest app) =>
    app.name.isEmpty ? app.appId : app.name;

bool _validFilter(String filter) => filter.split(',').every((part) {
  final separator = part.indexOf('=');
  return separator > 0 && part.substring(0, separator).trim().isNotEmpty;
});

bool _validPayload(String payload) {
  try {
    return jsonDecode(payload) is Map<String, Object?>;
  } on FormatException {
    return false;
  }
}

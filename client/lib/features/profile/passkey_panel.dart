import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';

import '../../core/pass_api.dart';
import '../auth/passkey_client.dart';

class EnrollmentTile extends StatelessWidget {
  const EnrollmentTile({
    super.key,
    required this.api,
    required this.totpEnabled,
  });

  final PassApi api;
  final bool totpEnabled;

  @override
  Widget build(BuildContext context) => OxwaldListTile(
    title: 'Ключи доступа',
    leading: const OxwaldIconTile(icon: Icons.key_rounded),
    showChevron: true,
    onTap: () => OxwaldAdaptiveModal.show<void>(
      context: context,
      title: 'Ключи доступа',
      builder: (_) =>
          _PasskeyList(client: PasskeyClient(api), totpEnabled: totpEnabled),
    ),
  );
}

class _PasskeyList extends StatefulWidget {
  const _PasskeyList({required this.client, required this.totpEnabled});

  final PasskeyClient client;
  final bool totpEnabled;

  @override
  State<_PasskeyList> createState() => _PasskeyListState();
}

class _PasskeyListState extends State<_PasskeyList> {
  late Future<List<PasskeySummary>> _keys = widget.client.list();

  void _reload() {
    final keys = widget.client.list();
    setState(() {
      _keys = keys;
    });
  }

  Future<void> _change([PasskeySummary? key]) async {
    final changed = await OxwaldAdaptiveModal.show<bool>(
      context: context,
      title: key == null ? 'Добавить ключ доступа' : 'Отозвать ключ доступа',
      isDismissible: false,
      builder: (_) => _PasskeyChange(
        client: widget.client,
        totpEnabled: widget.totpEnabled,
        keyToRevoke: key,
      ),
    );
    if (changed == true && mounted) _reload();
  }

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: OxwaldSpacing.s12,
    children: [
      FutureBuilder<List<PasskeySummary>>(
        future: _keys,
        builder: (context, snapshot) {
          if (snapshot.connectionState != ConnectionState.done) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return OxwaldEmptyState(
              icon: Icons.error_outline_rounded,
              title: 'Не удалось загрузить ключи доступа',
              action: OxwaldButton(label: 'Повторить', onPressed: _reload),
            );
          }
          final keys = snapshot.requireData;
          if (keys.isEmpty) return const Text('Ключей доступа пока нет.');
          return OxwaldGroupedList(
            children: [
              for (final key in keys)
                OxwaldListTile(
                  title: _keyName(key),
                  subtitle: _keyDates(context, key),
                  trailing: TextButton(
                    onPressed: () => _change(key),
                    child: const Text('Отозвать'),
                  ),
                ),
            ],
          );
        },
      ),
      OxwaldButton(label: 'Добавить ключ доступа', onPressed: () => _change()),
    ],
  );
}

String _keyName(PasskeySummary key) =>
    key.name.isEmpty ? 'Ключ доступа' : key.name;

String _keyDates(BuildContext context, PasskeySummary key) {
  final localizations = MaterialLocalizations.of(context);
  String format(DateTime date) {
    final local = date.toLocal();
    final day = localizations.formatCompactDate(local);
    final time = localizations.formatTimeOfDay(TimeOfDay.fromDateTime(local));
    return '$day $time';
  }

  final created = 'Создан ${format(key.createdAt)}';
  final used = key.lastUsedAt;
  return used == null ? created : '$created\nПоследний вход ${format(used)}';
}

class _PasskeyChange extends StatefulWidget {
  const _PasskeyChange({
    required this.client,
    required this.totpEnabled,
    this.keyToRevoke,
  });

  final PasskeyClient client;
  final bool totpEnabled;
  final PasskeySummary? keyToRevoke;

  @override
  State<_PasskeyChange> createState() => _PasskeyChangeState();
}

class _PasskeyChangeState extends State<_PasskeyChange> {
  final _name = TextEditingController();
  final _password = TextEditingController();
  final _totp = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _name.dispose();
    _password.dispose();
    _totp.dispose();
    super.dispose();
  }

  bool get _ready =>
      _password.text.isNotEmpty &&
      (!widget.totpEnabled || _totp.text.trim().isNotEmpty);

  Future<void> _submit() async {
    if (!_ready || _busy) return;
    final key = widget.keyToRevoke;
    final name = _name.text.trim();
    if (utf8.encode(name).length > 120) {
      setState(() => _error = 'Сократите название ключа доступа.');
      return;
    }
    final password = _password.text;
    final code = widget.totpEnabled ? _totp.text : null;
    FocusScope.of(context).unfocus();
    setState(() {
      _error = null;
      _busy = true;
    });
    try {
      if (key == null) {
        final added = await widget.client.register(
          name: name.isEmpty ? null : name,
          password: password,
          totp: code,
        );
        if (mounted) Navigator.of(context).pop(added);
      } else {
        await widget.client.revoke(id: key.id, password: password, totp: code);
        if (mounted) Navigator.of(context).pop(true);
      }
    } on PassApiException catch (error) {
      if (!mounted) return;
      if (key != null && error.code == 'not_found') {
        Navigator.of(context).pop(true);
        return;
      }
      setState(
        () => _error = switch (error.code) {
          'invalid_password' => 'Проверьте текущий пароль.',
          'invalid_totp' => 'Проверьте код двухфакторной защиты.',
          'totp_required' => 'Введите код двухфакторной защиты.',
          _ => error.message,
        },
      );
    } on Exception {
      if (mounted) {
        setState(
          () => _error = key == null
              ? 'Не удалось создать ключ доступа.'
              : 'Не удалось отозвать ключ доступа.',
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final key = widget.keyToRevoke;
    return PopScope(
      canPop: !_busy,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: OxwaldSpacing.s12,
        children: [
          if (key == null)
            OxwaldTextField(
              controller: _name,
              label: 'Название ключа',
              optionalLabel: 'необязательно',
              enabled: !_busy,
            )
          else
            Text(
              'После отзыва «${_keyName(key)}» больше не подойдёт для входа.',
            ),
          OxwaldTextField(
            controller: _password,
            label: 'Текущий пароль',
            obscureText: true,
            enabled: !_busy,
            onChanged: (_) => setState(() {}),
          ),
          if (widget.totpEnabled)
            OxwaldTextField(
              controller: _totp,
              label: 'Код двухфакторной защиты',
              enabled: !_busy,
              onChanged: (_) => setState(() {}),
            ),
          if (_error case final error?) Text(error),
          OxwaldButton(
            label: key == null
                ? 'Создать ключ доступа'
                : 'Отозвать ключ доступа',
            variant: key == null
                ? OxwaldButtonVariant.primary
                : OxwaldButtonVariant.danger,
            onPressed: _ready && !_busy ? _submit : null,
            isLoading: _busy,
          ),
          TextButton(
            onPressed: _busy ? null : () => Navigator.of(context).pop(false),
            child: const Text('Отмена'),
          ),
        ],
      ),
    );
  }
}

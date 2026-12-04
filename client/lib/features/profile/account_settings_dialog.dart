import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';

import '../../core/pass_api.dart';

class AccountSettingsDialog extends StatefulWidget {
  const AccountSettingsDialog({
    super.key,
    required this.api,
    this.currentEmail,
  });

  final PassApi api;
  final String? currentEmail;

  @override
  State<AccountSettingsDialog> createState() => _AccountSettingsDialogState();
}

class _AccountSettingsDialogState extends State<AccountSettingsDialog> {
  final _currentPassword = TextEditingController();
  late final _newValue = TextEditingController(text: widget.currentEmail);
  final _confirmation = TextEditingController();
  bool _saving = false;
  String? _error;

  bool get _changingEmail => widget.currentEmail != null;

  @override
  void dispose() {
    _currentPassword.dispose();
    _newValue.dispose();
    _confirmation.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_saving) return;
    final current = _currentPassword.text;
    final value = _changingEmail
        ? _newValue.text.trim().toLowerCase()
        : _newValue.text;
    final validation = switch ((_changingEmail, value)) {
      _ when current.isEmpty => 'Введите текущий пароль.',
      (true, _) when !value.contains('@') => 'Укажите действительный email.',
      (false, _) when value.runes.length < 8 => 'Введите не менее 8 символов.',
      (false, _) when utf8.encode(value).length > 1024 =>
        'Пароль слишком длинный.',
      (false, _) when value == current => 'Придумайте новый пароль.',
      (false, _) when value != _confirmation.text =>
        'Новые пароли не совпадают.',
      _ => null,
    };
    if (validation != null) {
      setState(() => _error = validation);
      return;
    }

    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await widget.api.request(
        'PUT',
        _changingEmail ? 'profile/email' : 'auth/password',
        body: {
          'current_password': current,
          (_changingEmail ? 'email' : 'new_password'): value,
        },
      );
      if (mounted) Navigator.of(context).pop(_changingEmail ? value : '');
    } on Exception catch (error) {
      if (!mounted) return;
      setState(() {
        _saving = false;
        _error = switch (error) {
          PassApiException(code: 'invalid_password') =>
            'Текущий пароль введён неверно.',
          PassApiException(code: 'conflict') when _changingEmail =>
            'Email недоступен. Проверьте адрес и повторите попытку.',
          PassApiException(code: 'invalid_input') when _changingEmail =>
            'Укажите действительный email.',
          _ => 'Не удалось сохранить изменения. Попробуйте ещё раз.',
        };
      });
    }
  }

  @override
  Widget build(BuildContext context) => SingleChildScrollView(
    child: Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: OxwaldSpacing.s12,
      children: [
        OxwaldTextField(
          controller: _currentPassword,
          label: 'Текущий пароль',
          obscureText: true,
          enabled: !_saving,
          textInputAction: TextInputAction.next,
        ),
        OxwaldTextField(
          controller: _newValue,
          label: _changingEmail ? 'Новый email' : 'Новый пароль',
          keyboardType: _changingEmail ? TextInputType.emailAddress : null,
          obscureText: !_changingEmail,
          enabled: !_saving,
          textInputAction: _changingEmail
              ? TextInputAction.done
              : TextInputAction.next,
          onSubmitted: _changingEmail ? (_) => _submit() : null,
        ),
        if (!_changingEmail)
          OxwaldTextField(
            controller: _confirmation,
            label: 'Повторите новый пароль',
            obscureText: true,
            enabled: !_saving,
            onSubmitted: (_) => _submit(),
          ),
        if (_error case final error?)
          Semantics(
            liveRegion: true,
            child: Text(
              error,
              style: context.oxText.bodyMedium.copyWith(
                color: context.oxColors.warnInk,
              ),
            ),
          ),
        OxwaldButton(
          label: 'Сохранить',
          isLoading: _saving,
          onPressed: _submit,
        ),
      ],
    ),
  );
}

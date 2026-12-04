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
    title: 'Добавить ключ доступа',
    leading: const OxwaldIconTile(icon: Icons.key_rounded),
    showChevron: true,
    onTap: () async {
      final added = await OxwaldAdaptiveModal.show<bool>(
        context: context,
        title: 'Ключ доступа',
        builder: (_) => _EnrollPasskey(api: api, totpEnabled: totpEnabled),
      );
      if (added == true && context.mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(const SnackBar(content: Text('Ключ доступа добавлен.')));
      }
    },
  );
}

class _EnrollPasskey extends StatefulWidget {
  const _EnrollPasskey({required this.api, required this.totpEnabled});

  final PassApi api;
  final bool totpEnabled;

  @override
  State<_EnrollPasskey> createState() => _EnrollPasskeyState();
}

class _EnrollPasskeyState extends State<_EnrollPasskey> {
  final _password = TextEditingController();
  final _totp = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _password.dispose();
    _totp.dispose();
    super.dispose();
  }

  bool get _ready =>
      _password.text.isNotEmpty &&
      (!widget.totpEnabled || _totp.text.trim().isNotEmpty);

  Future<void> _add() async {
    if (!_ready || _busy) return;
    setState(() {
      _error = null;
      _busy = true;
    });
    try {
      await PasskeyClient(widget.api).register(
        password: _password.text,
        totp: widget.totpEnabled ? _totp.text.trim() : null,
      );
      if (mounted) Navigator.of(context).pop(true);
    } on PassApiException catch (error) {
      if (mounted) setState(() => _error = error.message);
    } on Exception {
      if (mounted) setState(() => _error = 'Не удалось создать ключ доступа.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: OxwaldSpacing.s12,
    children: [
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
        label: 'Создать ключ доступа',
        onPressed: _ready && !_busy ? _add : null,
        isLoading: _busy,
      ),
    ],
  );
}

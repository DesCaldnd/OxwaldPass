import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/pass_api.dart';
import '../auth/passkey_client.dart';
import 'passkey_panel.dart';

class TotpPanel extends StatelessWidget {
  const TotpPanel({super.key, required this.api, required this.enabled});

  final PassApi api;
  final bool enabled;

  Future<void> _openWizard(BuildContext context) =>
      OxwaldAdaptiveModal.show<void>(
        context: context,
        title: enabled
            ? 'Отключить двухфакторную защиту'
            : 'Настроить двухфакторную защиту',
        builder: (_) => _TotpWizard(api: api, disabling: enabled),
      );

  Future<void> _openSecurityPage(BuildContext context) async {
    final issuer = api.issuer;
    var opened = false;
    try {
      opened = await launchUrl(
        issuer.replace(pathSegments: [...issuer.pathSegments, 'security']),
        mode: LaunchMode.externalApplication,
      );
    } on Exception {
      // An unavailable browser and a rejected launch use the same message.
    }
    if (!opened && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Не удалось открыть страницу безопасности в браузере.'),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) => OxwaldGroupedList(
    header: 'Безопасность',
    children: [
      OxwaldListTile(
        title: 'Двухфакторная защита',
        subtitle: enabled
            ? 'TOTP включён'
            : 'Защитить вход кодом из приложения',
        leading: const OxwaldIconTile(icon: Icons.shield_outlined),
        showChevron: true,
        onTap: () => _openWizard(context),
      ),
      if (defaultTargetPlatform == TargetPlatform.macOS) ...[
        if (api.issuer.scheme == 'https')
          OxwaldListTile(
            title: 'Добавить ключ доступа',
            subtitle: 'Открыть страницу безопасности в браузере',
            leading: const OxwaldIconTile(icon: Icons.key_rounded),
            trailing: const Icon(Icons.open_in_new_rounded),
            onTap: () => _openSecurityPage(context),
          ),
      ] else if (PasskeyClient.supported)
        EnrollmentTile(api: api, totpEnabled: enabled),
    ],
  );
}

class _TotpWizard extends StatefulWidget {
  const _TotpWizard({required this.api, required this.disabling});

  final PassApi api;
  final bool disabling;

  @override
  State<_TotpWizard> createState() => _TotpWizardState();
}

class _TotpWizardState extends State<_TotpWizard> {
  late final Future<JsonObject>? _setup = widget.disabling
      ? null
      : widget.api.request('POST', 'auth/totp/setup');
  final _code = TextEditingController();
  bool _busy = false;
  bool _verified = false;
  String? _error;

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  Future<void> _verify() async {
    final code = _code.text.trim();
    if (_busy || code.isEmpty) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (widget.disabling) {
        await widget.api.request('DELETE', 'auth/totp', body: {'code': code});
      } else {
        await widget.api.request(
          'POST',
          'auth/totp/verify',
          body: {'code': code},
        );
      }
      await widget.api.updateLocalProfile({'totp_enabled': !widget.disabling});
      if (!mounted) return;
      _code.clear();
      if (widget.disabling) {
        Navigator.of(context).pop();
      } else {
        setState(() => _verified = true);
      }
    } on Exception {
      if (mounted) {
        setState(
          () => _error = 'Не удалось подтвердить код. Попробуйте ещё раз.',
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (widget.disabling) return _form();
    return FutureBuilder<JsonObject>(
      future: _setup,
      builder: (context, snapshot) {
        if (snapshot.hasError) {
          return OxwaldEmptyState(
            icon: Icons.error_outline_rounded,
            title: 'Не удалось начать настройку',
            action: OxwaldButton(
              label: 'Закрыть',
              onPressed: () => Navigator.pop(context),
            ),
          );
        }
        final setup = snapshot.data;
        if (setup == null) {
          return const Center(child: CircularProgressIndicator());
        }
        if (_verified) {
          final codes = (setup['backup_codes'] as List<Object?>).cast<String>();
          return Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: OxwaldSpacing.s12,
            children: [
              Text(
                'Сохраните одноразовые резервные коды.',
                style: context.oxText.bodyMedium,
              ),
              SelectableText(codes.join('\n'), style: context.oxText.mono),
              OxwaldButton(
                label: 'Готово',
                onPressed: () => Navigator.of(context).pop(),
              ),
            ],
          );
        }
        return _form(setup: setup);
      },
    );
  }

  Widget _form({JsonObject? setup}) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: OxwaldSpacing.s12,
    children: [
      if (setup != null)
        OxwaldQrCard(
          title: 'Добавьте OxwaldPass в приложение для кодов',
          qrWidget: QrImageView(
            data: setup['otpauth_url'] as String,
            size: 148,
          ),
          code: setup['secret'] as String,
        ),
      OxwaldTextField(
        controller: _code,
        label: widget.disabling
            ? 'Одноразовый или резервный код'
            : 'Код из приложения',
        keyboardType: widget.disabling
            ? TextInputType.visiblePassword
            : TextInputType.number,
        textInputAction: TextInputAction.done,
        errorText: _error,
        enabled: !_busy,
        onSubmitted: (_) => _verify(),
        onChanged: (_) => setState(() {}),
      ),
      OxwaldButton(
        label: widget.disabling ? 'Отключить' : 'Подтвердить',
        variant: widget.disabling
            ? OxwaldButtonVariant.danger
            : OxwaldButtonVariant.primary,
        isLoading: _busy,
        onPressed: _code.text.trim().isEmpty || _busy ? null : _verify,
      ),
    ],
  );
}

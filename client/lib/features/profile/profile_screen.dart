import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import '../../core/pass_api.dart';
import '../../core/updates/release_push.dart';
import 'account_settings_dialog.dart';
import 'groups_panel.dart';
import 'totp_panel.dart';
import 'vault_panel.dart';

class ProfileScreen extends StatefulWidget {
  const ProfileScreen({
    super.key,
    required this.api,
    required this.session,
    required this.onOpenUpdates,
    this.onOpenAdmin,
    this.releasePush,
    this.onThemeChanged,
  });

  final PassApi api;
  final PassSession session;
  final VoidCallback onOpenUpdates;
  final VoidCallback? onOpenAdmin;
  final ReleasePush? releasePush;
  final ValueChanged<proto.ThemeMode>? onThemeChanged;

  @override
  State<ProfileScreen> createState() => _ProfileScreenState();
}

class _ProfileScreenState extends State<ProfileScreen> {
  late final _users = proto.UserServiceClient(widget.api.grpcChannel);
  late Future<proto.UserProfile> _profile;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    _profile = _loadProfile();
  }

  Future<proto.UserProfile> _loadProfile() async {
    final response = await _users.getMyProfile(
      proto.GetMyProfileRequest(),
      options: widget.api.grpcOptions,
    );
    return response.profile;
  }

  Future<void> _update(proto.UpdateMyProfileRequest request) async {
    if (_saving) return;
    setState(() => _saving = true);
    try {
      final response = await _users.updateMyProfile(
        request,
        options: widget.api.grpcOptions,
      );
      if (request.hasDisplayName()) {
        await widget.api.updateLocalProfile({
          'display_name': response.profile.displayName,
        });
      }
      if (!mounted) return;
      setState(() {
        _profile = Future.value(response.profile);
      });
      if (request.hasTheme()) {
        widget.onThemeChanged?.call(response.profile.theme.themeMode);
      }
    } on Exception {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Не удалось сохранить профиль.')),
        );
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _editName(String current) async {
    final value = await askProfileText(
      context,
      title: 'Отображаемое имя',
      initialValue: current,
    );
    if (value == null || value == current || !mounted) return;
    await _update(proto.UpdateMyProfileRequest(displayName: value));
  }

  Future<void> _editEmail(String current) async {
    final email = await OxwaldAdaptiveModal.show<String>(
      context: context,
      title: 'Изменить email',
      builder: (_) =>
          AccountSettingsDialog(api: widget.api, currentEmail: current),
    );
    if (email == null || !mounted) return;
    setState(() => _profile = _loadProfile());
    await widget.api.updateLocalProfile({'email': email});
  }

  Future<void> _changePassword() async {
    final result = await OxwaldAdaptiveModal.show<String>(
      context: context,
      title: 'Сменить пароль',
      builder: (_) => AccountSettingsDialog(api: widget.api),
    );
    if (result != null && mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(const SnackBar(content: Text('Пароль изменён.')));
    }
  }

  Future<void> _editAppearance(proto.UserThemePreferences saved) async {
    final theme = await OxwaldAdaptiveModal.show<proto.ThemeMode>(
      context: context,
      title: 'Оформление',
      builder: (context) => OxwaldGroupedList(
        children: [
          for (final (mode, label) in [
            (proto.ThemeMode.THEME_MODE_SYSTEM, 'Системная тема'),
            (proto.ThemeMode.THEME_MODE_DARK, 'Тёмная тема'),
            (proto.ThemeMode.THEME_MODE_LIGHT, 'Светлая тема'),
          ])
            OxwaldListTile(
              title: label,
              trailing: saved.themeMode == mode
                  ? const Icon(Icons.check_rounded)
                  : null,
              onTap: () => Navigator.of(context).pop(mode),
            ),
        ],
      ),
    );
    if (theme == null || !mounted || theme == saved.themeMode) return;
    final preferences = proto.UserThemePreferences(
      accentHex: saved.accentHex,
      themeMode: theme,
      highContrast: saved.highContrast,
      reducedMotion: saved.reducedMotion,
    );
    await _update(proto.UpdateMyProfileRequest(theme: preferences));
  }

  Future<void> _logout() async {
    try {
      await widget.api.logout();
    } on Exception {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Не удалось завершить сеанс.')),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) => ListView(
    padding: context.oxDensity.pagePadding,
    children: [
      FutureBuilder<proto.UserProfile>(
        future: _profile,
        builder: (context, snapshot) {
          final profile = snapshot.data;
          final name = profile?.displayName ?? widget.session.displayName;
          final email = profile?.email ?? widget.session.email;
          return OxwaldGroupedList(
            header: 'Личные данные',
            children: [
              OxwaldListTile(
                title: 'Отображаемое имя',
                subtitle: name,
                leading: const OxwaldIconTile(
                  icon: Icons.person_outline_rounded,
                ),
                showChevron: true,
                onTap: _saving ? null : () => _editName(name),
              ),
              OxwaldListTile(
                title: 'Логин',
                subtitle: widget.session.username,
                leading: const OxwaldIconTile(
                  icon: Icons.alternate_email_rounded,
                ),
              ),
              OxwaldListTile(
                title: 'Email',
                subtitle: email,
                value: profile == null
                    ? null
                    : profile.emailVerified
                    ? 'Подтверждён'
                    : 'Не подтверждён',
                leading: const OxwaldIconTile(icon: Icons.mail_outline_rounded),
                showChevron: true,
                onTap: _saving ? null : () => _editEmail(email),
              ),
              if (snapshot.hasError)
                OxwaldListTile(
                  title: 'Повторить загрузку профиля',
                  leading: const OxwaldIconTile(icon: Icons.refresh_rounded),
                  onTap: () => setState(() {
                    _profile = _loadProfile();
                  }),
                ),
              if (profile != null)
                OxwaldListTile(
                  title: 'Оформление',
                  leading: const OxwaldIconTile(icon: Icons.palette_outlined),
                  showChevron: true,
                  onTap: _saving ? null : () => _editAppearance(profile.theme),
                ),
            ],
          );
        },
      ),
      const SizedBox(height: OxwaldSpacing.s16),
      GroupsPanel(api: widget.api, userId: widget.session.userId),
      const SizedBox(height: OxwaldSpacing.s16),
      OxwaldGroupedList(
        header: 'Безопасность',
        children: [
          OxwaldListTile(
            title: 'Сменить пароль',
            leading: const OxwaldIconTile(icon: Icons.lock_outline_rounded),
            showChevron: true,
            onTap: _changePassword,
          ),
        ],
      ),
      const SizedBox(height: OxwaldSpacing.s16),
      TotpPanel(
        api: widget.api,
        enabled: widget.session.user['totp_enabled'] == true,
      ),
      const SizedBox(height: OxwaldSpacing.s16),
      VaultPanel(loadUsage: () => widget.api.request('GET', 'vault/usage')),
      const SizedBox(height: OxwaldSpacing.s16),
      OxwaldGroupedList(
        header: 'Приложения',
        children: [
          OxwaldListTile(
            title: 'Центр обновлений',
            leading: const OxwaldIconTile(icon: Icons.download_rounded),
            showChevron: true,
            onTap: widget.onOpenUpdates,
          ),
          if (widget.releasePush case final push?) _ReleasePushTile(push: push),
        ],
      ),
      const SizedBox(height: OxwaldSpacing.s16),
      OxwaldGroupedList(
        children: [
          if (widget.onOpenAdmin case final openAdmin?)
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
            onTap: _logout,
          ),
        ],
      ),
    ],
  );
}

class _ReleasePushTile extends StatelessWidget {
  const _ReleasePushTile({required this.push});

  final ReleasePush push;

  Future<void> _toggle(BuildContext context, ReleasePushState state) async {
    final problem = await push.setEnabled(!state.enabled);
    if (!context.mounted || problem == null) return;
    OxwaldToast.show(context, message: problem, tone: OxwaldTone.warn);
  }

  @override
  Widget build(BuildContext context) => ValueListenableBuilder(
    valueListenable: push.state,
    builder: (context, state, _) => OxwaldListTile(
      title: 'Push об обновлениях',
      subtitle: switch (state) {
        ReleasePushState.off => 'Нужен ntfy с сервером oxwald.ru/ntfy',
        ReleasePushState.waiting => 'Подключение к ntfy…',
        ReleasePushState.on => 'Включены',
        ReleasePushState.failed => 'Проверьте сервер oxwald.ru/ntfy в ntfy',
      },
      leading: const OxwaldIconTile(icon: Icons.notifications_outlined),
      trailing: OxwaldSwitch(
        semanticLabel: 'Push об обновлениях',
        value: state.enabled,
        onChanged: (_) => _toggle(context, state),
      ),
    ),
  );
}

Future<String?> askProfileText(
  BuildContext context, {
  required String title,
  String initialValue = '',
  String? hint,
}) => OxwaldAdaptiveModal.show<String>(
  context: context,
  title: title,
  builder: (context) =>
      _ProfileTextDialog(initialValue: initialValue, hint: hint),
);

class _ProfileTextDialog extends StatefulWidget {
  const _ProfileTextDialog({required this.initialValue, required this.hint});

  final String initialValue;
  final String? hint;

  @override
  State<_ProfileTextDialog> createState() => _ProfileTextDialogState();
}

class _ProfileTextDialogState extends State<_ProfileTextDialog> {
  late final _controller = TextEditingController(text: widget.initialValue);

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _save() {
    final value = _controller.text.trim();
    if (value.isNotEmpty) Navigator.of(context).pop(value);
  }

  @override
  Widget build(BuildContext context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: OxwaldSpacing.s12,
    children: [
      OxwaldTextField(
        controller: _controller,
        hintText: widget.hint,
        onSubmitted: (_) => _save(),
        onChanged: (_) => setState(() {}),
      ),
      OxwaldButton(
        label: 'Продолжить',
        onPressed: _controller.text.trim().isEmpty ? null : _save,
      ),
    ],
  );
}

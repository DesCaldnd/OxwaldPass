import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:oxwald_design/oxwald_design.dart';

import '../../core/pass_api.dart';
import 'passkey_client.dart';

class AuthScreen extends StatefulWidget {
  const AuthScreen({
    super.key,
    required this.api,
    this.initialInviteCode,
    this.onPasskey,
    this.onQr,
  });

  final PassApi api;
  final String? initialInviteCode;
  final Future<void> Function(String identifier)? onPasskey;
  final Future<void> Function()? onQr;

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

enum _Form { signIn, register }

enum _RegistrationMode { inviteOnly, approvalQueue, closed }

class _AuthScreenState extends State<AuthScreen> {
  final _identifier = TextEditingController();
  final _password = TextEditingController();
  final _totp = TextEditingController();
  final _username = TextEditingController();
  final _displayName = TextEditingController();
  final _email = TextEditingController();
  final _newPassword = TextEditingController();
  final _invite = TextEditingController();
  final _note = TextEditingController();

  _Form _form = _Form.signIn;
  _RegistrationMode? _registrationMode;
  bool _loadingMode = false;
  bool _busy = false;
  bool _needsTotp = false;
  bool _usingBackupCode = false;
  String? _error;
  String? _status;

  Future<void> Function(String)? get _passkeyAction =>
      widget.onPasskey ??
      (PasskeyClient.supported
          ? (identifier) => PasskeyClient(widget.api).signIn(identifier)
          : null);

  @override
  void initState() {
    super.initState();
    final invite = widget.initialInviteCode;
    if (invite != null && invite.isNotEmpty) {
      _invite.text = invite;
      _form = _Form.register;
      unawaited(_loadRegistrationMode());
    }
  }

  @override
  void didUpdateWidget(covariant AuthScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    final invite = widget.initialInviteCode;
    if (invite != null && invite != oldWidget.initialInviteCode) {
      _invite.text = invite;
      _switchForm(_Form.register);
    }
  }

  @override
  void dispose() {
    for (final controller in [
      _identifier,
      _password,
      _totp,
      _username,
      _displayName,
      _email,
      _newPassword,
      _invite,
      _note,
    ]) {
      controller.dispose();
    }
    super.dispose();
  }

  void _switchForm(_Form form) {
    if (_busy || form == _form) return;
    FocusScope.of(context).unfocus();
    setState(() {
      _form = form;
      _error = null;
      _status = null;
      _needsTotp = false;
      _usingBackupCode = false;
      _password.clear();
      _newPassword.clear();
      _totp.clear();
    });
    if (form == _Form.register) unawaited(_loadRegistrationMode());
  }

  Future<void> _loadRegistrationMode() async {
    if (_loadingMode) return;
    setState(() {
      _loadingMode = true;
      _registrationMode = null;
      _error = null;
    });
    try {
      final response = await widget.api.request(
        'GET',
        'auth/registration-mode',
        authenticated: false,
      );
      final mode = switch (response['mode']) {
        'INVITE_ONLY' => _RegistrationMode.inviteOnly,
        'APPROVAL_QUEUE' => _RegistrationMode.approvalQueue,
        'CLOSED' => _RegistrationMode.closed,
        _ => throw const PassApiException(
          502,
          'invalid_response',
          'Сервер вернул неизвестный режим регистрации.',
        ),
      };
      if (mounted) setState(() => _registrationMode = mode);
    } on Exception catch (error) {
      if (mounted && _form == _Form.register) {
        setState(() => _error = _errorMessage(error));
      }
    } finally {
      if (mounted) setState(() => _loadingMode = false);
    }
  }

  String _errorMessage(Exception error) => switch (error) {
    PassApiException(:final code, :final message) => switch (code) {
      'unauthorized' => 'Проверьте логин и пароль.',
      'totp_required' => 'Введите код из приложения-аутентификатора.',
      'invalid_totp' => 'Код 2FA не подошёл. Проверьте его и повторите вход.',
      'invalid_invite' => 'Приглашение недействительно или истекло.',
      'registration_closed' => 'Регистрация сейчас закрыта.',
      'conflict' => 'Логин или email уже используется.',
      'invalid_input' => message,
      _ => message,
    },
    SocketException() ||
    TimeoutException() ||
    http.ClientException() => 'Сервер недоступен. Проверьте подключение.',
    _ => 'Не удалось завершить действие. Попробуйте ещё раз.',
  };

  Future<void> _submit(Future<void> Function() action) async {
    if (_busy) return;
    FocusScope.of(context).unfocus();
    setState(() {
      _busy = true;
      _error = null;
      _status = null;
    });
    try {
      await action();
    } on Exception catch (error) {
      if (!mounted) return;
      setState(() {
        if (error is PassApiException &&
            (error.code == 'totp_required' || error.code == 'invalid_totp')) {
          _needsTotp = true;
          _totp.clear();
        }
        _error = _errorMessage(error);
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _login() => _submit(() async {
    final identifier = _identifier.text.trim();
    final code = _totp.text.replaceAll(RegExp(r'\s+'), '');
    if (identifier.isEmpty || _password.text.isEmpty) {
      setState(() => _error = 'Введите логин или email и пароль.');
      return;
    }
    if (_needsTotp && code.isEmpty) {
      setState(() => _error = 'Введите код 2FA.');
      return;
    }
    await widget.api.login(
      identifier: identifier,
      password: _password.text,
      totpCode: _needsTotp ? code : null,
    );
    if (mounted) {
      _password.clear();
      _totp.clear();
    }
  });

  Future<void> _register() => _submit(() async {
    final username = _username.text.trim();
    final email = _email.text.trim();
    final password = _newPassword.text;
    final inviteOnly = _registrationMode == _RegistrationMode.inviteOnly;
    final rawInvite = _invite.text.trim();
    final invite = rawInvite.toLowerCase().startsWith('oxw-')
        ? rawInvite.toUpperCase()
        : rawInvite;
    if (username.isEmpty ||
        email.isEmpty ||
        password.isEmpty ||
        (inviteOnly && invite.isEmpty)) {
      setState(() => _error = 'Заполните обязательные поля.');
      return;
    }
    final status = await widget.api.register(
      username: username,
      email: email,
      password: password,
      displayName: _displayName.text.trim(),
      inviteCode: inviteOnly ? invite : null,
      note: inviteOnly ? null : _note.text.trim(),
    );
    if (!mounted) return;
    _newPassword.clear();
    if (status == 'PENDING_APPROVAL') {
      setState(
        () => _status = 'Заявка отправлена. Дождитесь решения владельца.',
      );
    }
  });

  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(
      child: LayoutBuilder(
        builder: (context, constraints) {
          final expanded = constraints.maxWidth >= 900;
          final form = _buildForm(context);
          return Center(
            child: SingleChildScrollView(
              padding: EdgeInsets.all(expanded ? 40 : 24),
              child: ConstrainedBox(
                constraints: BoxConstraints(maxWidth: expanded ? 980 : 440),
                child: expanded
                    ? Row(
                        crossAxisAlignment: CrossAxisAlignment.center,
                        children: [
                          Expanded(child: _hero(context, expanded: true)),
                          const SizedBox(width: 40),
                          SizedBox(
                            width: 420,
                            child: OxwaldCard(
                              padding: const EdgeInsets.all(24),
                              child: form,
                            ),
                          ),
                        ],
                      )
                    : Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          _hero(context, expanded: false),
                          const SizedBox(height: 28),
                          form,
                        ],
                      ),
              ),
            ),
          );
        },
      ),
    ),
  );

  Widget _hero(BuildContext context, {required bool expanded}) {
    final title = Text(
      'OxwaldPass',
      style: Theme.of(context).textTheme.headlineMedium,
    );
    final description = Text(
      expanded
          ? 'Единый хаб и SSO для компьютера'
          : 'Один аккаунт для всей экосистемы',
      style: Theme.of(
        context,
      ).textTheme.bodyMedium?.copyWith(color: context.oxColors.textSecondary),
    );
    final logo = SizedBox(
      width: expanded ? 68 : 92,
      height: expanded ? 68 : 92,
      child: const CustomPaint(painter: _PassMark()),
    );
    if (!expanded) {
      return Column(
        children: [
          logo,
          const SizedBox(height: 20),
          title,
          const SizedBox(height: 6),
          description,
        ],
      );
    }
    return Row(
      children: [
        logo,
        const SizedBox(width: 16),
        Flexible(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [title, const SizedBox(height: 4), description],
          ),
        ),
      ],
    );
  }

  Widget _buildForm(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      OxwaldSegmentedControl<_Form>(
        segments: const [
          OxwaldSegment(value: _Form.signIn, label: 'Вход'),
          OxwaldSegment(value: _Form.register, label: 'Регистрация'),
        ],
        selected: _form,
        onChanged: _switchForm,
        expand: true,
      ),
      const SizedBox(height: 18),
      if (_error case final error?) ...[
        Semantics(
          liveRegion: true,
          child: OxwaldBanner(message: error, tone: OxwaldTone.danger),
        ),
        const SizedBox(height: 12),
      ],
      if (_status case final status?)
        Semantics(
          liveRegion: true,
          child: OxwaldBanner(message: status, tone: OxwaldTone.ok),
        )
      else if (_form == _Form.signIn)
        ..._loginFields()
      else
        ..._registrationFields(),
      const SizedBox(height: 18),
      Text(
        widget.api.issuer.toString(),
        textAlign: TextAlign.center,
        style: Theme.of(
          context,
        ).textTheme.bodySmall?.copyWith(color: context.oxColors.textSecondary),
      ),
    ],
  );

  List<Widget> _loginFields() => [
    if (_passkeyAction case final onPasskey?) ...[
      OxwaldButton(
        label: 'Войти с passkey',
        icon: Icons.key_rounded,
        onPressed: _busy
            ? null
            : () => _submit(() => onPasskey(_identifier.text.trim())),
      ),
      const SizedBox(height: 10),
    ],
    if (widget.onQr case final onQr?) ...[
      OxwaldButton(
        label: 'Войти по QR с другого устройства',
        variant: OxwaldButtonVariant.tonal,
        icon: Icons.qr_code_rounded,
        onPressed: _busy ? null : () => _submit(onQr),
      ),
      const SizedBox(height: 10),
    ],
    if (_passkeyAction != null || widget.onQr != null) ...[
      const Center(child: Text('или паролем')),
      const SizedBox(height: 14),
    ],
    OxwaldTextField(
      key: const ValueKey('login-identifier'),
      controller: _identifier,
      label: 'Логин или email',
      keyboardType: TextInputType.emailAddress,
      textInputAction: TextInputAction.next,
      enabled: !_busy,
    ),
    const SizedBox(height: 10),
    OxwaldTextField(
      key: const ValueKey('login-password'),
      controller: _password,
      label: 'Пароль',
      obscureText: true,
      onSubmitted: (_) => unawaited(_login()),
      enabled: !_busy,
    ),
    if (_needsTotp) ...[
      const SizedBox(height: 10),
      OxwaldTextField(
        key: const ValueKey('login-totp'),
        controller: _totp,
        label: _usingBackupCode ? 'Код восстановления' : 'Код 2FA TOTP',
        keyboardType: _usingBackupCode
            ? TextInputType.text
            : TextInputType.number,
        mono: true,
        autofocus: true,
        onSubmitted: (_) => unawaited(_login()),
        enabled: !_busy,
      ),
      OxwaldButton(
        label: _usingBackupCode
            ? 'Использовать TOTP'
            : 'Использовать код восстановления',
        variant: OxwaldButtonVariant.ghost,
        onPressed: _busy
            ? null
            : () => setState(() {
                _usingBackupCode = !_usingBackupCode;
                _totp.clear();
              }),
      ),
    ],
    const SizedBox(height: 12),
    OxwaldButton(
      label: _needsTotp ? 'Подтвердить вход' : 'Войти в аккаунт',
      variant: _passkeyAction == null && widget.onQr == null
          ? OxwaldButtonVariant.primary
          : OxwaldButtonVariant.tonal,
      onPressed: _login,
      isLoading: _busy,
      expand: true,
    ),
  ];

  List<Widget> _registrationFields() {
    if (_loadingMode) return [const Center(child: CircularProgressIndicator())];
    if (_registrationMode == null) {
      return [
        OxwaldButton(label: 'Повторить', onPressed: _loadRegistrationMode),
      ];
    }
    if (_registrationMode == _RegistrationMode.closed) {
      return [const OxwaldBanner(message: 'Регистрация сейчас закрыта.')];
    }
    final inviteOnly = _registrationMode == _RegistrationMode.inviteOnly;
    return [
      OxwaldTextField(
        key: const ValueKey('register-username'),
        controller: _username,
        label: 'Логин',
        textInputAction: TextInputAction.next,
        enabled: !_busy,
      ),
      const SizedBox(height: 10),
      OxwaldTextField(
        controller: _displayName,
        label: 'Имя',
        optionalLabel: 'необязательно',
        textInputAction: TextInputAction.next,
        enabled: !_busy,
      ),
      const SizedBox(height: 10),
      OxwaldTextField(
        key: const ValueKey('register-email'),
        controller: _email,
        label: 'Email',
        keyboardType: TextInputType.emailAddress,
        textInputAction: TextInputAction.next,
        enabled: !_busy,
      ),
      const SizedBox(height: 10),
      OxwaldTextField(
        key: const ValueKey('register-password'),
        controller: _newPassword,
        label: 'Пароль',
        obscureText: true,
        textInputAction: TextInputAction.next,
        enabled: !_busy,
      ),
      const SizedBox(height: 10),
      if (inviteOnly)
        OxwaldTextField(
          key: const ValueKey('register-invite'),
          controller: _invite,
          label: 'Код приглашения',
          hintText: 'OXW-XXXX',
          mono: true,
          onSubmitted: (_) => unawaited(_register()),
          enabled: !_busy,
        )
      else
        OxwaldTextField(
          controller: _note,
          label: 'Сообщение владельцу',
          optionalLabel: 'необязательно',
          maxLines: 2,
          enabled: !_busy,
        ),
      const SizedBox(height: 12),
      OxwaldButton(
        label: inviteOnly ? 'Зарегистрироваться' : 'Отправить заявку',
        onPressed: _register,
        isLoading: _busy,
        expand: true,
      ),
    ];
  }
}

class _PassMark extends CustomPainter {
  const _PassMark();

  @override
  void paint(Canvas canvas, Size size) {
    canvas.save();
    canvas.scale(size.width / 512, size.height / 512);
    const bounds = Rect.fromLTWH(0, 0, 512, 512);
    canvas.drawRRect(
      RRect.fromRectAndRadius(bounds, const Radius.circular(112)),
      Paint()
        ..shader = const LinearGradient(
          colors: [Color(0xFF372768), Color(0xFF181229)],
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
        ).createShader(bounds),
    );
    const ring = Rect.fromLTWH(128, 128, 256, 256);
    canvas.drawArc(
      ring,
      -0.1745,
      5.2359,
      false,
      Paint()
        ..shader = const LinearGradient(
          colors: [Color(0xFFCFC5FF), Color(0xFF7652D3)],
        ).createShader(ring)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 36
        ..strokeCap = StrokeCap.round,
    );
    final dots = Paint()..color = const Color(0xFFD6D0FF);
    canvas.drawCircle(const Offset(128, 256), 9, dots);
    canvas.drawCircle(const Offset(256, 384), 9, dots);
    canvas.drawCircle(const Offset(346.5, 346.5), 9, dots);
    final accent = Paint()..color = OxwaldAccents.id.accent;
    canvas.drawCircle(const Offset(354.05, 173.72), 20, accent);
    canvas.drawCircle(const Offset(256, 238), 32, accent);
    canvas.drawPath(
      Path()
        ..moveTo(243, 254)
        ..lineTo(269, 254)
        ..lineTo(282, 315)
        ..quadraticBezierTo(284, 324, 274, 324)
        ..lineTo(238, 324)
        ..quadraticBezierTo(228, 324, 230, 315)
        ..close(),
      accent,
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(_PassMark oldDelegate) => false;
}

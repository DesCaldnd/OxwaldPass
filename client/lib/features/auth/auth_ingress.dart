import 'dart:async';
import 'dart:collection';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/linux_sso_host.dart';
import '../../core/native_ingress.dart';
import '../../core/pass_api.dart';

class AuthIngress extends StatefulWidget {
  const AuthIngress({
    super.key,
    required this.api,
    required this.child,
    this.onShare,
    this.onOpenUpdates,
    this.onReleasePushChanged,
    this.ingress = const NativeIngress(),
  });

  static String? inviteCodeOf(BuildContext context) =>
      context.dependOnInheritedWidgetOfExactType<_InviteCode>()?.code;

  final PassApi api;
  final Widget child;
  final Future<void> Function(NativeShare)? onShare;
  final VoidCallback? onOpenUpdates;
  final VoidCallback? onReleasePushChanged;
  final NativeIngress ingress;

  @override
  State<AuthIngress> createState() => _AuthIngressState();
}

class _AuthIngressState extends State<AuthIngress> {
  final _pending =
      Queue<
        ({
          NativeSso request,
          DateTime receivedAt,
          bool returnInBrowser,
          Completer<String?>? socketReply,
        })
      >();
  LinuxSsoHost? _linuxSso;
  bool _draining = false;
  bool _rescan = false;
  bool _scheduled = false;
  bool _showingConsent = false;
  String? _invite;

  @override
  void initState() {
    super.initState();
    widget.ingress.setEventsAvailableHandler(_drain);
    widget.api.session.addListener(_schedule);
    unawaited(_startLinuxSso());
    _schedule();
  }

  @override
  void didUpdateWidget(covariant AuthIngress oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.api != oldWidget.api) {
      oldWidget.api.session.removeListener(_schedule);
      widget.api.session.addListener(_schedule);
      _schedule();
    }
  }

  @override
  void dispose() {
    widget.api.session.removeListener(_schedule);
    widget.ingress.setEventsAvailableHandler(null);
    for (final pending in _pending) {
      pending.socketReply?.complete(null);
    }
    final linuxSso = _linuxSso;
    if (linuxSso != null) unawaited(linuxSso.close().catchError((Object _) {}));
    super.dispose();
  }

  Future<void> _startLinuxSso() async {
    try {
      final host = await LinuxSsoHost.start((request) {
        final reply = Completer<String?>();
        if (!mounted || _pending.length >= 16) return Future.value();
        unawaited(_presentLinuxWindow());
        _enqueueConsent(request, returnInBrowser: false, socketReply: reply);
        _schedule();
        return reply.future;
      });
      if (mounted) {
        _linuxSso = host;
      } else {
        await host?.close();
      }
    } on Exception {
      // The OAuth browser fallback remains available without a local broker.
    }
  }

  Future<void> _presentLinuxWindow() async {
    try {
      await const MethodChannel(
        'ru.oxwald.pass/tray',
      ).invokeMethod<void>('presentWindow');
    } on PlatformException {
      // The window manager may restrict focus requests.
    } on MissingPluginException {
      // Files and local SSO can still work without tray integration.
    }
  }

  void _schedule() {
    if (_scheduled) return;
    _scheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      if (mounted) unawaited(_drain());
    });
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  Future<void> _drain() async {
    if (!mounted) return;
    if (_draining) {
      _rescan = true;
      return;
    }
    _draining = true;
    try {
      final events = await widget.ingress.takeEvents();
      for (final event in events) {
        if (!mounted) return;
        switch (event) {
          case NativeOpenUpdates():
            widget.onOpenUpdates?.call();
          case NativeReleasePushChanged():
            widget.onReleasePushChanged?.call();
          case NativeLink(:final uri):
            final oauth = _oauthRequest(uri);
            if (oauth != null) {
              _enqueueConsent(oauth, returnInBrowser: true);
              continue;
            }
            final query = uri.queryParameters;
            final queryInvite = query['invite'] ?? query['code'];
            final pathInvite =
                uri.host == 'invite' && uri.pathSegments.length == 1
                ? uri.pathSegments.first
                : null;
            final code = queryInvite ?? pathInvite;
            if (code != null &&
                code.length <= 256 &&
                widget.api.session.value == null) {
              setState(() => _invite = code);
            }
          case NativeShare():
            final handle = widget.onShare;
            if (handle != null) unawaited(_handleShare(handle, event));
          case NativeSso():
            _enqueueConsent(event, returnInBrowser: false);
        }
      }
    } on Exception {
      if (mounted) {
        OxwaldToast.show(
          context,
          message: 'Не удалось обработать входящий запрос.',
          tone: OxwaldTone.danger,
        );
      }
    } finally {
      _draining = false;
      if (_rescan && mounted) {
        _rescan = false;
        _schedule();
      }
    }
    if (mounted) unawaited(_processConsent());
  }

  NativeSso? _oauthRequest(Uri uri) {
    if (uri.host != 'authorize' || uri.path.isNotEmpty) return null;
    final parameters = uri.queryParametersAll;
    if (parameters.values.any((values) => values.length != 1)) return null;
    final query = uri.queryParameters;
    if (query['response_type'] != 'code') return null;
    final redirect = Uri.tryParse(query['redirect_uri'] ?? '');
    if (redirect == null ||
        redirect.scheme != 'https' ||
        redirect.host.isEmpty ||
        redirect.userInfo.isNotEmpty ||
        redirect.hasFragment) {
      return null;
    }
    return NativeSso.parse({
      'client_id': query['client_id'],
      'code_challenge': query['code_challenge'],
      'code_challenge_method': query['code_challenge_method'] ?? '',
      'state': query['state'],
      'nonce': query['nonce'],
      'scopes': (query['scope'] ?? 'openid').split(RegExp(r'\s+')),
    }, redirectUri: query['redirect_uri']);
  }

  void _enqueueConsent(
    NativeSso request, {
    required bool returnInBrowser,
    Completer<String?>? socketReply,
  }) {
    if (_pending.length >= 16) return;
    _pending.add((
      request: request,
      receivedAt: DateTime.now(),
      returnInBrowser: returnInBrowser,
      socketReply: socketReply,
    ));
  }

  Future<void> _handleShare(
    Future<void> Function(NativeShare) handle,
    NativeShare event,
  ) async {
    try {
      await handle(event);
    } on Exception {
      if (!mounted) return;
      OxwaldToast.show(
        context,
        message: 'Не удалось открыть полученный файл или ссылку.',
        tone: OxwaldTone.danger,
      );
    }
  }

  Future<void> _processConsent() async {
    final session = widget.api.session.value;
    if (session == null || _showingConsent || _pending.isEmpty) return;
    _showingConsent = true;
    final (:request, :receivedAt, :returnInBrowser, :socketReply) = _pending
        .removeFirst();
    ({String? code})? outcome;
    try {
      if (DateTime.now().difference(receivedAt) <
          const Duration(seconds: 100)) {
        outcome = await _confirmConsent(request, session);
      }
      if (returnInBrowser && outcome != null) {
        await _returnToBrowser(request, outcome.code);
      }
    } on Exception {
      if (mounted) {
        OxwaldToast.show(
          context,
          message: 'Не удалось подтвердить вход в приложение.',
          tone: OxwaldTone.danger,
        );
      }
    } finally {
      try {
        if (socketReply != null) {
          socketReply.complete(outcome?.code);
        } else if (!returnInBrowser) {
          await widget.ingress.completeSso(
            request,
            authorizationCode: outcome?.code,
          );
        }
      } on Exception {
        // The native activity or pipe can close while the consent dialog is open.
      } finally {
        _showingConsent = false;
        if (mounted && _pending.isNotEmpty) _schedule();
      }
    }
  }

  Future<void> _returnToBrowser(NativeSso request, String? code) async {
    final target = Uri.parse(request.redirectUri);
    final query = <String, Object>{...target.queryParametersAll}
      ..remove('code')
      ..remove('error')
      ..remove('error_description')
      ..['state'] = request.state;
    if (code == null) {
      query['error'] = 'access_denied';
    } else {
      query['code'] = code;
    }
    if (!await launchUrl(
      target.replace(queryParameters: query),
      mode: LaunchMode.externalApplication,
    )) {
      throw const FormatException(
        'Unable to open the registered OAuth return URI',
      );
    }
  }

  Future<({String? code})?> _confirmConsent(
    NativeSso request,
    PassSession session,
  ) async {
    const root = 'auth/native-consent';
    final challenge = await widget.api.request(
      'POST',
      root,
      body: {
        'client_id': request.clientId,
        'redirect_uri': request.redirectUri,
        'code_challenge': request.codeChallenge,
        'code_challenge_method': 'S256',
        'nonce': ?request.nonce,
        'scopes': request.scopes,
      },
    );
    if (!mounted || widget.api.session.value?.sessionId != session.sessionId) {
      return null;
    }
    final id = challenge['challenge_id'];
    final name = challenge['app_name'];
    final isExternal = challenge['app_tier'] == 'EXTERNAL';
    final rawScopes = challenge['requested_scopes'];
    if (id is! String || name is! String || rawScopes is! List) {
      throw const FormatException('Invalid native consent response');
    }
    final scopes = rawScopes
        .whereType<JsonObject>()
        .map((scope) => scope['title'])
        .whereType<String>()
        .toList();
    final approved = await OxwaldAdaptiveModal.show<bool>(
      context: context,
      title: isExternal ? 'Подключить $name' : 'Войти в $name',
      builder: (context) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (scopes.isNotEmpty)
            OxwaldCard(
              variant: OxwaldCardVariant.inset,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 180),
                child: SingleChildScrollView(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        isExternal
                            ? 'Внешнее приложение запрашивает доступ'
                            : 'Приложение запрашивает доступ',
                      ),
                      const SizedBox(height: 8),
                      for (final scope in scopes) Text('• $scope'),
                    ],
                  ),
                ),
              ),
            ),
          const SizedBox(height: 16),
          OxwaldSsoButton(
            userName: session.displayName,
            userSubtitle: session.email,
            continuePrefix: 'Продолжить как',
            onPressed: () => Navigator.pop(context, true),
          ),
          const SizedBox(height: 8),
          OxwaldButton(
            label: 'Отмена',
            variant: OxwaldButtonVariant.ghost,
            onPressed: () => Navigator.pop(context, false),
          ),
        ],
      ),
    );
    if (!mounted || widget.api.session.value?.sessionId != session.sessionId) {
      return null;
    }
    final completion = await widget.api.request(
      'POST',
      '$root/${Uri.encodeComponent(id)}',
      body: {'approved': approved == true},
    );
    if (!mounted || widget.api.session.value?.sessionId != session.sessionId) {
      return null;
    }
    final code = completion['authorization_code'];
    return (
      code: approved == true && code is String && code.isNotEmpty ? code : null,
    );
  }

  @override
  Widget build(BuildContext context) =>
      _InviteCode(code: _invite, child: widget.child);
}

class _InviteCode extends InheritedWidget {
  const _InviteCode({required this.code, required super.child});

  final String? code;

  @override
  bool updateShouldNotify(covariant _InviteCode oldWidget) =>
      oldWidget.code != code;
}

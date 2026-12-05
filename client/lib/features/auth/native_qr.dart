import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../core/pass_api.dart';
import 'native_qr_data.dart';

class QrSignIn extends StatefulWidget {
  const QrSignIn({super.key, required this.api});

  static Future<void> show(BuildContext context, PassApi api) async {
    await OxwaldAdaptiveModal.show<void>(
      context: context,
      title: 'Вход по QR',
      builder: (_) => QrSignIn(api: api),
    );
  }

  final PassApi api;

  @override
  State<QrSignIn> createState() => _QrSignInState();
}

class _QrSignInState extends State<QrSignIn> {
  late final _client = NativeQrClient(widget.api);
  Timer? _timer;
  NativeQrRequest? _request;
  String? _error;
  bool _loading = true;
  int _generation = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_begin());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _begin() async {
    final generation = ++_generation;
    _timer?.cancel();
    setState(() {
      _loading = true;
      _request = null;
      _error = null;
    });
    try {
      final request = await _client.start();
      if (!mounted || generation != _generation) return;
      setState(() {
        _request = request;
        _loading = false;
      });
      _schedule(request, generation);
    } on Exception {
      if (mounted && generation == _generation) {
        _stop('Не удалось создать QR-код.');
      }
    } on TypeError {
      if (mounted && generation == _generation) {
        _stop('Сервер вернул неожиданный ответ.');
      }
    }
  }

  void _schedule(NativeQrRequest request, int generation) {
    _timer = Timer(
      const Duration(seconds: 1),
      () => _poll(request, generation),
    );
  }

  Future<void> _poll(NativeQrRequest request, int generation) async {
    if (!mounted || generation != _generation) return;
    if (!DateTime.now().isBefore(request.expiresAt)) {
      _stop('Срок действия QR-кода истёк.');
      return;
    }
    try {
      final result = await _client.poll(request);
      if (!mounted || generation != _generation) return;
      if (result.state == 'pending') {
        _schedule(request, generation);
      } else if (result.state == 'approved' && result.tokens != null) {
        await widget.api.acceptTokens(result.tokens!);
        if (mounted) Navigator.of(context).pop();
      } else {
        _stop(switch (result.state) {
          'denied' => 'Запрос входа отклонён.',
          'expired' => 'Срок действия QR-кода истёк.',
          _ => 'Запрос входа уже завершён.',
        });
      }
    } catch (_) {
      if (mounted && generation == _generation) {
        _stop('Не удалось завершить вход по QR.');
      }
    }
  }

  void _stop(String message) => setState(() {
    _request = null;
    _error = message;
    _loading = false;
  });

  @override
  Widget build(BuildContext context) {
    final request = _request;
    if (_loading) return const Center(child: CircularProgressIndicator());
    if (request == null) {
      return OxwaldEmptyState(
        icon: Icons.qr_code_rounded,
        title: _error ?? 'QR-код недоступен',
        compact: true,
        action: OxwaldButton(label: 'Новый QR-код', onPressed: _begin),
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: OxwaldSpacing.s12,
      children: [
        OxwaldQrCard(
          title: 'Отсканируйте в OxwaldPass',
          caption:
              'Откройте «Подтвердить вход» на устройстве, где уже выполнен вход.',
          qrWidget: QrImageView(
            data: request.scan.uri.toString(),
            size: 192,
            backgroundColor: Colors.white,
          ),
        ),
        OxwaldMetricTile(
          label: 'Выберите это число на другом устройстве',
          value: '${request.number}',
        ),
        OxwaldButton(
          label: 'Копировать ссылку',
          icon: Icons.copy_outlined,
          variant: OxwaldButtonVariant.tonal,
          onPressed: () async {
            await Clipboard.setData(
              ClipboardData(text: request.scan.uri.toString()),
            );
            if (!context.mounted) return;
            OxwaldToast.show(context, message: 'Ссылка скопирована');
          },
        ),
      ],
    );
  }
}

class QrApprover extends StatefulWidget {
  const QrApprover({super.key, required this.api, this.initialLink});

  static Future<void> show(
    BuildContext context,
    PassApi api, {
    String? initialLink,
  }) async {
    await OxwaldAdaptiveModal.show<void>(
      context: context,
      title: 'Подтвердить вход',
      builder: (_) => QrApprover(api: api, initialLink: initialLink),
    );
  }

  final PassApi api;
  final String? initialLink;

  @override
  State<QrApprover> createState() => _QrApproverState();
}

class _QrApproverState extends State<QrApprover> {
  late final _client = NativeQrClient(widget.api);
  late final _text = TextEditingController(text: widget.initialLink);
  NativeQrScan? _scan;
  NativeQrDetails? _details;
  NativeDeviceQrDetails? _deviceDetails;
  bool _camera = false;
  bool _busy = false;
  String? _message;
  bool _terminal = false;

  @override
  void initState() {
    super.initState();
    if (widget.initialLink != null) unawaited(_inspect(widget.initialLink!));
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  Future<void> _inspect(String raw) async {
    if (_busy || _terminal || _details != null || _deviceDetails != null) {
      return;
    }
    final scan = NativeQrScan.parse(raw);
    final device = scan == null ? NativeDeviceQrScan.parse(raw) : null;
    if (scan == null && device == null) {
      if (!_camera) {
        setState(() => _message = 'Введите ссылку из QR-кода OxwaldPass.');
      }
      return;
    }
    setState(() {
      _camera = false;
      _busy = true;
      _message = null;
    });
    try {
      if (scan != null) {
        final details = await _client.inspect(scan);
        if (!mounted) return;
        setState(() {
          _scan = scan;
          _details = details;
        });
      } else {
        final details = await _client.inspectDevice(device!);
        if (!mounted) return;
        setState(() => _deviceDetails = details);
      }
    } catch (_) {
      if (mounted) setState(() => _message = 'Запрос входа недоступен.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _decide(int number, bool approve) async {
    final device = _deviceDetails;
    if (_busy || (_scan == null && device == null)) return;
    setState(() {
      _busy = true;
      _message = null;
    });
    try {
      final approved = device == null
          ? await _client.decide(_scan!, number, approve)
          : await _client.decideDevice(device, approve);
      if (!mounted) return;
      setState(() {
        _terminal = true;
        _message = approved ? 'Вход подтверждён' : 'Запрос входа отклонён';
      });
    } catch (_) {
      if (mounted) {
        setState(() => _message = 'Не удалось ответить на запрос входа.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_terminal) {
      return OxwaldEmptyState(
        icon: Icons.qr_code_rounded,
        title: _message!,
        compact: true,
        action: OxwaldButton(
          label: 'Закрыть',
          onPressed: () => Navigator.of(context).pop(),
        ),
      );
    }
    final details = _details;
    final device = _deviceDetails;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: OxwaldSpacing.s12,
      children: [
        if (device != null) ...[
          Text(device.appName, style: context.oxText.titleSmall),
          if (widget.api.session.value case final account?)
            Text(account.displayName, style: context.oxText.bodySmall),
          Text(
            'Сверьте этот код с кодом на экране входа.',
            style: context.oxText.body,
          ),
          Text(device.userCode, style: context.oxText.titleLarge),
          if (device.scopes.isNotEmpty)
            Text(device.scopes.join(' · '), style: context.oxText.bodySmall),
          OxwaldButton(
            label: 'Код совпадает, подтвердить вход',
            onPressed: _busy ? null : () => _decide(0, true),
          ),
          OxwaldButton(
            label: 'Отклонить вход',
            variant: OxwaldButtonVariant.tonal,
            onPressed: _busy ? null : () => _decide(0, false),
          ),
        ] else if (details != null) ...[
          Text(details.deviceName, style: context.oxText.titleSmall),
          Text(
            'Выберите число, которое видите на экране входа.',
            style: context.oxText.body,
          ),
          Wrap(
            spacing: OxwaldSpacing.s8,
            runSpacing: OxwaldSpacing.s8,
            children: [
              for (final number in details.choices)
                OxwaldButton(
                  label: '$number',
                  onPressed: _busy ? null : () => _decide(number, true),
                ),
            ],
          ),
          OxwaldButton(
            label: 'Отклонить вход',
            variant: OxwaldButtonVariant.tonal,
            onPressed: _busy ? null : () => _decide(0, false),
          ),
        ] else ...[
          if (_camera)
            SizedBox(
              height: 240,
              child: MobileScanner(
                onDetect: (capture) {
                  for (final barcode in capture.barcodes) {
                    if (barcode.format == BarcodeFormat.qrCode &&
                        barcode.rawValue != null) {
                      unawaited(_inspect(barcode.rawValue!));
                    }
                  }
                },
                errorBuilder: (_, _) => const Center(
                  child: Text('Камера недоступна. Вставьте ссылку из QR-кода.'),
                ),
              ),
            )
          else if (Platform.isAndroid)
            OxwaldButton(
              label: 'Сканировать QR',
              icon: Icons.qr_code_scanner_rounded,
              onPressed: _busy ? null : () => setState(() => _camera = true),
            ),
          OxwaldTextField(
            controller: _text,
            label: 'Ссылка из QR-кода',
            enabled: !_busy,
            onSubmitted: (value) => _inspect(value),
          ),
          OxwaldButton(
            label: 'Проверить ссылку',
            variant: OxwaldButtonVariant.tonal,
            onPressed: _busy ? null : () => _inspect(_text.text),
          ),
        ],
        if (_busy) const LinearProgressIndicator(),
        if (_message case final message?)
          Text(
            message,
            style: context.oxText.bodySmall.copyWith(
              color: context.oxColors.danger,
            ),
          ),
      ],
    );
  }
}

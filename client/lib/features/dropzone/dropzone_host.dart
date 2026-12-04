import 'dart:async';
import 'dart:io';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mime/mime.dart';
import 'package:oxwald_design/oxwald_design.dart';

import '../../core/native_ingress.dart';
import '../../core/pass_api.dart';
import 'dropzone_router.dart';

class DropzoneHost extends StatefulWidget {
  const DropzoneHost({
    super.key,
    required this.api,
    required this.router,
    required this.builder,
  });

  final PassApi api;
  final DropzoneRouter router;
  final Widget Function(
    BuildContext context,
    Future<void> Function(NativeShare) onShare,
    VoidCallback? openDropzone,
  )
  builder;

  @override
  State<DropzoneHost> createState() => _DropzoneHostState();
}

class _DropzoneHostState extends State<DropzoneHost> {
  static const _tray = MethodChannel('ru.oxwald.pass/tray');
  final _pending = <NativeShare>[];
  bool _dragged = false;
  bool _busy = false;
  bool _scheduled = false;

  bool get _desktop => Platform.isWindows || Platform.isLinux;
  bool get _signedIn => widget.api.session.value != null;

  @override
  void initState() {
    super.initState();
    widget.api.session.addListener(_onSession);
    if (_desktop) {
      _tray.setMethodCallHandler((call) async {
        if (call.method == 'openDropzone') unawaited(_pickFiles());
      });
    }
  }

  @override
  void dispose() {
    widget.api.session.removeListener(_onSession);
    if (_desktop) _tray.setMethodCallHandler(null);
    super.dispose();
  }

  void _onSession() {
    setState(() {});
    _scheduleIncoming();
  }

  Future<void> _queueShare(NativeShare share) async {
    if (_pending.length >= 8) _pending.removeAt(0);
    _pending.add(share);
    if (!_signedIn) {
      _notify('Войдите, чтобы отправить полученный файл или ссылку.');
    }
    _scheduleIncoming();
  }

  void _scheduleIncoming() {
    if (_scheduled || !_signedIn || _pending.isEmpty) return;
    _scheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      if (mounted && !_busy && _signedIn && _pending.isNotEmpty) {
        final share = _pending.removeAt(0);
        unawaited(
          _withContent(() async {
            final files = await Future.wait(
              share.uris
                  .take(32)
                  .map(
                    (uri) => widget.router.describeAndroid(uri, share.mimeType),
                  ),
            );
            return SharedContent(files: files, text: share.text);
          }, android: true),
        );
      }
    });
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  Future<void> _pickFiles() async {
    if (!_signedIn) {
      _notify('Войдите, чтобы открыть Dropzone.');
      return;
    }
    if (_busy) return;
    await _withContent(
      () async => _desktopContent(await openFiles()),
      android: false,
    );
  }

  Future<SharedContent> _desktopContent(List<XFile> files) async {
    final items = <SharedItem>[];
    for (final file in files.take(32)) {
      if (await FileSystemEntity.type(file.path) != FileSystemEntityType.file) {
        continue;
      }
      final data = await file
          .openRead(0, 32)
          .fold<List<int>>([], (bytes, chunk) => bytes..addAll(chunk));
      items.add(
        SharedItem(
          name: file.name,
          mimeType:
              file.mimeType ?? lookupMimeType(file.path, headerBytes: data),
          uri: File(file.path).absolute.uri,
          size: await file.length(),
        ),
      );
    }
    return SharedContent(files: items);
  }

  Future<void> _withContent(
    Future<SharedContent> Function() read, {
    required bool android,
  }) async {
    if (_busy || !_signedIn) return;
    setState(() => _busy = true);
    try {
      final content = await read();
      if (content.files.isEmpty && (content.text?.isEmpty ?? true)) return;
      final target = await widget.router.targets(content);
      if (!mounted || !_signedIn) return;
      final destination = await _choose(content, target);
      if (destination == null || !mounted || !_signedIn) return;
      final sent = android
          ? await widget.router.forwardAndroid(content, destination)
          : await widget.router.forwardDesktop(content, destination);
      if (!sent) _notify('Приложение не приняло файл или ссылку.');
    } on Exception {
      _notify('Не удалось обработать файл или ссылку.');
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        _scheduleIncoming();
      }
    }
  }

  Future<DropzoneTarget?> _choose(
    SharedContent content,
    List<DropzoneTarget> targets,
  ) => OxwaldAdaptiveModal.show<DropzoneTarget>(
    context: context,
    title: 'Открыть в приложении',
    builder: (context) => Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: OxwaldSpacing.s12,
      children: [
        if (content.files.isNotEmpty)
          Text(
            content.files.map((file) => file.name).join(', '),
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: context.oxText.bodyMedium,
          )
        else if (content.text case final text?)
          Text(text, maxLines: 2, overflow: TextOverflow.ellipsis),
        OxwaldGroupedList(
          children: [
            if (targets.isEmpty)
              const OxwaldListTile(
                title: 'Нет установленных приложений для этого формата',
              ),
            for (final target in targets)
              OxwaldListTile(
                title: target.app.name,
                leading: const OxwaldIconTile(icon: Icons.open_in_new_rounded),
                showChevron: true,
                onTap: () => Navigator.of(context).pop(target),
              ),
          ],
        ),
      ],
    ),
  );

  void _notify(String message) {
    if (mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(message)));
    }
  }

  @override
  Widget build(BuildContext context) {
    final child = widget.builder(
      context,
      _queueShare,
      _desktop ? _pickFiles : null,
    );
    if (!_desktop) return child;
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(
          LogicalKeyboardKey.keyO,
          control: true,
          shift: true,
        ): _pickFiles,
      },
      child: Focus(
        autofocus: true,
        child: DropTarget(
          enable: _signedIn && !_busy,
          onDragEntered: (_) => setState(() => _dragged = true),
          onDragExited: (_) => setState(() => _dragged = false),
          onDragDone: (details) {
            setState(() => _dragged = false);
            unawaited(
              _withContent(
                () => _desktopContent(details.files),
                android: false,
              ),
            );
          },
          child: OxwaldDropzoneOverlay(
            isVisible: _dragged,
            title: 'Перетащите файлы сюда',
            subtitle:
                'OxwaldPass предложит установленные приложения для этих форматов.',
            child: child,
          ),
        ),
      ),
    );
  }
}

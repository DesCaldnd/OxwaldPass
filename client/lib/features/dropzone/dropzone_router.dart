import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:oxwald_intents/oxwald_intents.dart';
import 'package:oxwald_proto/oxwald_proto.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../shell/hub_catalog.dart';

class SharedItem {
  const SharedItem({
    required this.name,
    required this.mimeType,
    required this.uri,
    this.size,
  });

  final String name;
  final String? mimeType;
  final Uri uri;
  final int? size;
}

class SharedContent {
  const SharedContent({this.files = const [], this.text});

  final List<SharedItem> files;
  final String? text;
}

class DropzoneTarget {
  const DropzoneTarget(this.app, this.matches);

  final AppManifest app;
  final List<FileHandlerMatch> matches;
  int get priority => matches
      .map((match) => match.score)
      .reduce((left, right) => left < right ? left : right);
}

List<DropzoneTarget> matchDropzoneTargets(
  SharedContent content,
  Iterable<CatalogApp> apps,
) {
  const matcher = FileHandlerMatcher();
  final targets = <DropzoneTarget>[];
  final text = content.text?.trim();
  final items = [
    for (final file in content.files) (name: file.name, type: file.mimeType),
    if (text != null && text.isNotEmpty && content.files.isEmpty)
      (
        name: text.startsWith('magnet:') ? 'magnet:' : 'shared.txt',
        type: 'text/plain',
      ),
  ];
  if (items.isEmpty) return targets;

  for (final app in apps.where((app) => app.installed)) {
    final matches = [
      for (final item in items)
        matcher.matchManifest(
          app.manifest,
          item.name,
          mimeType: item.type,
          isInstalled: true,
        ),
    ];
    if (matches.every((match) => match != null)) {
      targets.add(
        DropzoneTarget(app.manifest, matches.cast<FileHandlerMatch>()),
      );
    }
  }
  targets.sort((a, b) {
    final score = b.priority.compareTo(a.priority);
    return score == 0 ? a.app.appId.compareTo(b.app.appId) : score;
  });
  return targets;
}

class DropzoneRouter {
  const DropzoneRouter(this._catalog);

  final HubCatalog _catalog;
  static const _share = MethodChannel('ru.oxwald.pass/share');
  static final _scheme = RegExp(r'^oxwald-?[a-z0-9]+(?:-[a-z0-9]+)*$');

  Future<List<DropzoneTarget>> targets(SharedContent content) async =>
      matchDropzoneTargets(content, await _catalog.listApps());

  Future<SharedItem> describeAndroid(Uri uri, String? fallbackMime) async {
    final description = await _share.invokeMapMethod<String, Object?>(
      'describe',
      {'uri': uri.toString()},
    );
    return SharedItem(
      name: description?['name'] as String? ?? 'Файл',
      mimeType: description?['mimeType'] as String? ?? fallbackMime,
      size: description?['size'] as int?,
      uri: uri,
    );
  }

  Future<bool> forwardAndroid(
    SharedContent content,
    DropzoneTarget target,
  ) async {
    final types = content.files.map((file) => file.mimeType).toSet();
    final mime = switch (types.length) {
      0 => 'text/plain',
      1 => types.single ?? 'application/octet-stream',
      _ => '*/*',
    };
    return await _share.invokeMethod<bool>('forward', {
          'packageName': target.app.androidPackage,
          'uris': [for (final file in content.files) file.uri.toString()],
          'mimeType': mime,
          'text': content.text,
        }) ??
        false;
  }

  Future<bool> forwardDesktop(
    SharedContent content,
    DropzoneTarget target,
  ) async {
    final scheme = target.app.uriScheme.trim().toLowerCase().replaceFirst(
      RegExp(r'(?:://|:)$'),
      '',
    );
    if (!_scheme.hasMatch(scheme)) return false;
    for (var index = 0; index < content.files.length; index++) {
      final file = content.files[index];
      final action = target.matches[index].handler.actionId;
      if (file.uri.scheme != 'file' || action.isEmpty) return false;
      // Match the OxwaldIntents SDK action deep-link envelope.
      final payload = base64UrlEncode(
        utf8.encode(
          jsonEncode({
            'path': file.uri.toFilePath(),
            'uri': file.uri.toString(),
            'mime_type': file.mimeType,
          }),
        ),
      );
      final link = Uri(
        scheme: scheme,
        host: 'action',
        pathSegments: [action],
        queryParameters: {'payload': payload},
      );
      if (!await launchUrl(link, mode: LaunchMode.externalApplication)) {
        return false;
      }
    }
    return content.files.isNotEmpty;
  }
}

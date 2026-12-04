import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';

import '../../core/pass_api.dart';

class VaultPanel extends StatefulWidget {
  const VaultPanel({super.key, required this.loadUsage});

  final Future<JsonObject> Function() loadUsage;

  @override
  State<VaultPanel> createState() => _VaultPanelState();
}

class _VaultPanelState extends State<VaultPanel> {
  late Future<JsonObject> _usage = widget.loadUsage();

  @override
  Widget build(BuildContext context) => FutureBuilder<JsonObject>(
    future: _usage,
    builder: (context, snapshot) {
      final usage = snapshot.data;
      final used = usage?['used_bytes'] as int? ?? 0;
      final quota = usage?['quota_bytes'] as int? ?? 0;
      return OxwaldGroupedList(
        header: 'E2E Sync Vault',
        children: [
          OxwaldListTile(
            title: 'Зашифрованные данные',
            leading: const OxwaldIconTile(icon: Icons.lock_outline_rounded),
            subtitle: switch (snapshot.connectionState) {
              ConnectionState.waiting => 'Загрузка…',
              _ when snapshot.hasError => 'Не удалось загрузить данные',
              _ => '${_size(used)} из ${_size(quota)}',
            },
            trailing: OxwaldIconButton(
              icon: Icons.refresh_rounded,
              semanticLabel: 'Обновить данные хранилища',
              tooltip: 'Обновить данные хранилища',
              onPressed: snapshot.connectionState == ConnectionState.waiting
                  ? null
                  : () => setState(() {
                      _usage = widget.loadUsage();
                    }),
            ),
          ),
          if (quota > 0)
            Padding(
              padding: const EdgeInsets.all(OxwaldSpacing.s12),
              child: OxwaldProgressBar(
                value: used / quota,
                autoThresholdColors: true,
                label: 'Занято в хранилище',
                valueText: '${_size(used)} из ${_size(quota)}',
              ),
            ),
          for (final app
              in (usage?['apps'] as List<Object?>? ?? const [])
                  .cast<JsonObject>())
            OxwaldListTile(
              title: app['name'] as String,
              subtitle: '${app['blob_count']} объектов',
              value: _size(app['used_bytes'] as int),
            ),
        ],
      );
    },
  );
}

String _size(int bytes) {
  if (bytes < 1024) return '$bytes Б';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} КБ';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} МБ';
}

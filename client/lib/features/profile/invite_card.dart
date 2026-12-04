import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:qr_flutter/qr_flutter.dart';

Future<void> showInviteCard(
  BuildContext context, {
  required String code,
  required String link,
  String? qrPayload,
}) => OxwaldAdaptiveModal.show<void>(
  context: context,
  title: 'Приглашение',
  builder: (context) => Column(
    mainAxisSize: MainAxisSize.min,
    crossAxisAlignment: CrossAxisAlignment.stretch,
    spacing: OxwaldSpacing.s12,
    children: [
      OxwaldQrCard(
        qrWidget: QrImageView(data: qrPayload ?? link, size: 148),
        code: code,
      ),
      SelectableText(link, style: context.oxText.caption),
      OxwaldButton(
        label: 'Копировать ссылку',
        icon: Icons.link_rounded,
        onPressed: () async {
          await Clipboard.setData(ClipboardData(text: link));
          if (context.mounted) {
            Navigator.of(context).pop();
          }
        },
      ),
    ],
  ),
);

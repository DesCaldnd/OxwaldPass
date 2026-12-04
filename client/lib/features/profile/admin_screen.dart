import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

import '../../core/pass_api.dart';
import 'invite_card.dart';

enum RegistrationMode {
  invite('INVITE_ONLY', 'По приглашению'),
  approval('APPROVAL_QUEUE', 'По заявке'),
  closed('CLOSED', 'Закрыта');

  const RegistrationMode(this.code, this.label);

  final String code;
  final String label;
}

typedef InviteTarget = ({String type, String? id, String label});
const noInviteTarget = (type: 'NONE', id: null, label: 'Без привязки');

abstract interface class AdminData {
  Future<RegistrationMode> mode();
  Future<void> setMode(RegistrationMode mode);
  Future<List<JsonObject>> invites();
  Future<List<JsonObject>> accessRequests();
  Future<List<InviteTarget>> inviteTargets();
  Future<JsonObject> createInvite(InviteTarget target);
  Future<void> revokeInvite(String id);
  Future<void> review(String id, {required bool approve});
}

class PassAdminData implements AdminData {
  PassAdminData(this._api);

  final PassApi _api;
  late final _groups = GroupsServiceClient(_api.grpcChannel);

  @override
  Future<RegistrationMode> mode() async {
    final response = await _api.request('GET', 'admin/registration');
    final code = response['mode'];
    return RegistrationMode.values.firstWhere(
      (mode) => mode.code == code,
      orElse: () => throw const FormatException('Unknown registration mode'),
    );
  }

  @override
  Future<void> setMode(RegistrationMode mode) async {
    await _api.request('PUT', 'admin/registration', body: {'mode': mode.code});
  }

  @override
  Future<List<JsonObject>> invites() async {
    final response = await _api.request('GET', 'admin/invites');
    return (response['invites'] as List<Object?>).cast<JsonObject>();
  }

  @override
  Future<List<JsonObject>> accessRequests() async {
    final response = await _api.request('GET', 'admin/requests');
    return (response['requests'] as List<Object?>).cast<JsonObject>();
  }

  @override
  Future<List<InviteTarget>> inviteTargets() async {
    final groups = await _groups.getMyGroups(
      GetMyGroupsRequest(),
      options: _api.grpcOptions,
    );
    return [
      noInviteTarget,
      if (groups.hasFamily())
        (
          type: 'FAMILY',
          id: groups.family.id,
          label: 'Семья · ${groups.family.name}',
        ),
      for (final team in groups.teams)
        (type: 'TEAM', id: team.id, label: 'Команда · ${team.name}'),
    ];
  }

  @override
  Future<JsonObject> createInvite(InviteTarget target) => _api.request(
    'POST',
    'admin/invites',
    body: {
      'target_group_type': target.type,
      'target_group_id': ?target.id,
      'max_uses': 1,
      'expires_in_hours': 24,
    },
  );

  @override
  Future<void> revokeInvite(String id) async {
    await _api.request('DELETE', 'admin/invites/${Uri.encodeComponent(id)}');
  }

  @override
  Future<void> review(String id, {required bool approve}) async {
    final action = approve ? 'approve' : 'reject';
    await _api.request(
      'POST',
      'admin/requests/${Uri.encodeComponent(id)}/$action',
    );
  }
}

class AdminScreen extends StatefulWidget {
  const AdminScreen({super.key, required this.data});

  final AdminData data;

  @override
  State<AdminScreen> createState() => _AdminScreenState();
}

class _AdminScreenState extends State<AdminScreen> {
  late Future<RegistrationMode> _mode;
  late Future<List<JsonObject>> _invites;
  late Future<List<JsonObject>> _requests;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  void _reload() {
    _mode = widget.data.mode();
    _invites = widget.data.invites();
    _requests = widget.data.accessRequests();
  }

  Future<void> _mutate(
    Future<void> Function() action,
    VoidCallback reload,
  ) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await action();
      if (mounted) setState(reload);
    } on Exception {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Не удалось сохранить изменение.')),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _createInvite() async {
    final targets = widget.data.inviteTargets();
    final target = await OxwaldAdaptiveModal.show<InviteTarget>(
      context: context,
      title: 'Создать приглашение',
      builder: (context) => FutureBuilder<List<InviteTarget>>(
        future: targets,
        builder: (context, snapshot) => OxwaldGroupedList(
          footer: 'Одно использование · 24 часа',
          children: [
            if (snapshot.connectionState == ConnectionState.waiting)
              const OxwaldListTile(title: 'Загрузка групп…')
            else ...[
              if (snapshot.hasError)
                const OxwaldListTile(title: 'Не удалось загрузить группы'),
              for (final target in snapshot.data ?? [noInviteTarget])
                OxwaldListTile(
                  title: target.label,
                  showChevron: true,
                  onTap: () => Navigator.of(context).pop(target),
                ),
            ],
          ],
        ),
      ),
    );
    if (target == null || !mounted) return;
    await _mutate(
      () async {
        final invite = await widget.data.createInvite(target);
        if (mounted) await _showInvite(invite);
      },
      () {
        _invites = widget.data.invites();
      },
    );
  }

  Future<void> _showInvite(JsonObject invite) async {
    final code = invite['code'] as String?;
    final link = invite['share_url'] as String?;
    if (code == null || link == null) return;
    await showInviteCard(context, code: code, link: link);
  }

  Future<void> _revokeInvite(JsonObject invite) async {
    final yes = await OxwaldAdaptiveModal.confirm(
      context: context,
      title: 'Отозвать приглашение?',
      message: invite['code'] as String?,
      confirmLabel: 'Отозвать',
      cancelLabel: 'Отмена',
      isDanger: true,
    );
    if (yes != true || !mounted) return;
    await _mutate(() => widget.data.revokeInvite(invite['id'] as String), () {
      _invites = widget.data.invites();
    });
  }

  @override
  Widget build(BuildContext context) => ListView(
    padding: context.oxDensity.pagePadding,
    children: [
      Align(
        alignment: Alignment.centerRight,
        child: OxwaldIconButton(
          icon: Icons.refresh_rounded,
          semanticLabel: 'Обновить админку',
          tooltip: 'Обновить админку',
          onPressed: _busy ? null : () => setState(_reload),
        ),
      ),
      FutureBuilder<RegistrationMode>(
        future: _mode,
        builder: (context, snapshot) => OxwaldGroupedList(
          header: 'Режим регистрации',
          children: [
            if (snapshot.hasError)
              const OxwaldListTile(title: 'Не удалось загрузить режим')
            else if (!snapshot.hasData)
              const OxwaldListTile(title: 'Загрузка…')
            else
              for (final mode in RegistrationMode.values)
                OxwaldListTile(
                  title: mode.label,
                  trailing: mode == snapshot.data
                      ? const OxwaldBadge(label: 'Активен', tone: OxwaldTone.ok)
                      : null,
                  onTap: _busy || mode == snapshot.data
                      ? null
                      : () => _mutate(() => widget.data.setMode(mode), () {
                          _mode = widget.data.mode();
                        }),
                ),
          ],
        ),
      ),
      const SizedBox(height: OxwaldSpacing.s20),
      FutureBuilder<List<JsonObject>>(
        future: _invites,
        builder: (context, snapshot) => OxwaldGroupedList(
          header: 'Приглашения',
          children: [
            OxwaldListTile(
              title: 'Создать приглашение',
              leading: const OxwaldIconTile(icon: Icons.add_rounded),
              showChevron: true,
              onTap: _busy ? null : _createInvite,
            ),
            if (snapshot.hasError)
              const OxwaldListTile(title: 'Не удалось загрузить приглашения')
            else if (!snapshot.hasData)
              const OxwaldListTile(title: 'Загрузка…')
            else
              for (final invite in snapshot.data!) _inviteTile(invite),
          ],
        ),
      ),
      const SizedBox(height: OxwaldSpacing.s20),
      FutureBuilder<List<JsonObject>>(
        future: _requests,
        builder: (context, snapshot) => OxwaldGroupedList(
          header: 'Заявки на регистрацию',
          children: [
            if (snapshot.hasError)
              const OxwaldListTile(title: 'Не удалось загрузить заявки')
            else if (!snapshot.hasData)
              const OxwaldListTile(title: 'Загрузка…')
            else if (snapshot.data!.isEmpty)
              const OxwaldListTile(title: 'Заявок пока нет')
            else
              for (final request in snapshot.data!) _requestTile(request),
          ],
        ),
      ),
    ],
  );

  Widget _inviteTile(JsonObject invite) {
    final revoked = invite['revoked_at'] != null;
    final code = invite['code'] as String? ?? 'Приглашение';
    return OxwaldListTile(
      title: code,
      subtitle: 'Использовано ${invite['used_count']} из ${invite['max_uses']}',
      value: revoked ? 'Отозвано' : null,
      leading: const OxwaldIconTile(icon: Icons.qr_code_rounded),
      trailing: revoked
          ? null
          : OxwaldIconButton(
              icon: Icons.close_rounded,
              semanticLabel: 'Отозвать $code',
              tooltip: 'Отозвать $code',
              onPressed: _busy ? null : () => _revokeInvite(invite),
            ),
      onTap: revoked ? null : () => _showInvite(invite),
    );
  }

  Widget _requestTile(JsonObject request) {
    final status = request['status'];
    final username = request['username'] as String? ?? 'Пользователь';
    return OxwaldListTile(
      title: username,
      subtitle: [
        request['email'],
        request['note'],
      ].whereType<String>().join(' · '),
      leading: const OxwaldIconTile(icon: Icons.person_add_alt_1_outlined),
      showChevron: status == 'PENDING',
      value: switch (status) {
        'APPROVED' => 'Одобрена',
        'REJECTED' => 'Отклонена',
        _ => null,
      },
      onTap: !_busy && status == 'PENDING'
          ? () => _review(request, username)
          : null,
    );
  }

  Future<void> _review(JsonObject request, String username) async {
    final approve = await OxwaldAdaptiveModal.show<bool>(
      context: context,
      title: 'Заявка · $username',
      builder: (context) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: OxwaldSpacing.s12,
        children: [
          if (request['email'] case final String email) SelectableText(email),
          if (request['note'] case final String note) SelectableText(note),
          OxwaldButton(
            label: 'Одобрить',
            onPressed: () => Navigator.of(context).pop(true),
          ),
          OxwaldButton(
            label: 'Отклонить',
            variant: OxwaldButtonVariant.danger,
            onPressed: () => Navigator.of(context).pop(false),
          ),
        ],
      ),
    );
    if (approve == null || !mounted) return;
    await _mutate(
      () => widget.data.review(request['id'] as String, approve: approve),
      () {
        _requests = widget.data.accessRequests();
      },
    );
  }
}

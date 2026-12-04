import 'package:flutter/material.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

import '../../core/pass_api.dart';
import 'invite_card.dart';
import 'profile_screen.dart';

class GroupsPanel extends StatefulWidget {
  const GroupsPanel({super.key, required this.api, required this.userId});

  final PassApi api;
  final String userId;

  @override
  State<GroupsPanel> createState() => _GroupsPanelState();
}

class _GroupsPanelState extends State<GroupsPanel> {
  late final _service = GroupsServiceClient(widget.api.grpcChannel);
  late Future<GetMyGroupsResponse> _groups = _load();
  bool _busy = false;

  Future<GetMyGroupsResponse> _load() => _service.getMyGroups(
    GetMyGroupsRequest(),
    options: widget.api.grpcOptions,
  );

  Future<void> _change(Future<void> Function() action) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await action();
      if (mounted) setState(_reload);
    } on Exception {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Не удалось обновить группу.')),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _reload() {
    _groups = _load();
  }

  Future<void> _create({required bool family}) async {
    final name = await askProfileText(
      context,
      title: family ? 'Создать Семью' : 'Создать Команду',
      hint: 'Название',
    );
    if (name == null || !mounted) return;
    await _change(() async {
      if (family) {
        await _service.createFamily(
          CreateFamilyRequest(name: name),
          options: widget.api.grpcOptions,
        );
      } else {
        await _service.createTeam(
          CreateTeamRequest(name: name),
          options: widget.api.grpcOptions,
        );
      }
    });
  }

  Future<void> _accept() async {
    final code = await askProfileText(
      context,
      title: 'Присоединиться по приглашению',
      hint: 'OXW-XXXX',
    );
    if (code == null || !mounted) return;
    await _change(() async {
      await _service.acceptInvite(
        AcceptInviteRequest(codeOrToken: code),
        options: widget.api.grpcOptions,
      );
    });
  }

  Future<void> _showGroup({
    required String id,
    required String name,
    required GroupType type,
    required List<GroupMember> members,
  }) async {
    final mayInvite = members.any(
      (member) =>
          member.userId == widget.userId &&
          (member.role == GroupRole.GROUP_ROLE_OWNER ||
              member.role == GroupRole.GROUP_ROLE_ADMIN),
    );
    final invite = await OxwaldAdaptiveModal.show<bool>(
      context: context,
      title: name,
      builder: (context) => OxwaldGroupedList(
        header: 'Участники',
        children: [
          for (final member in members)
            OxwaldListTile(
              title: member.displayName,
              value: switch (member.role) {
                GroupRole.GROUP_ROLE_OWNER => 'Владелец',
                GroupRole.GROUP_ROLE_ADMIN => 'Администратор',
                GroupRole.GROUP_ROLE_GUEST => 'Гость',
                _ => 'Участник',
              },
            ),
          if (mayInvite)
            OxwaldListTile(
              title: 'Создать приглашение в группу',
              leading: const OxwaldIconTile(
                icon: Icons.person_add_alt_1_outlined,
              ),
              showChevron: true,
              onTap: () => Navigator.of(context).pop(true),
            ),
        ],
      ),
    );
    if (invite != true || !mounted) return;
    await _change(() async {
      final response = await _service.createInvite(
        CreateInviteRequest(
          groupId: id,
          groupType: type,
          role: GroupRole.GROUP_ROLE_MEMBER,
          maxUses: 1,
        ),
        options: widget.api.grpcOptions,
      );
      if (!mounted) return;
      final result = response.invite;
      await showInviteCard(
        context,
        code: result.shortCode,
        link: result.inviteLink,
        qrPayload: result.qrPayload.isEmpty ? null : result.qrPayload,
      );
    });
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<GetMyGroupsResponse>(
    future: _groups,
    builder: (context, snapshot) {
      final data = snapshot.data;
      return OxwaldGroupedList(
        header: 'Семья и команды',
        children: [
          if (data == null)
            OxwaldListTile(
              title: snapshot.hasError
                  ? 'Повторить загрузку групп'
                  : 'Загрузка…',
              onTap: snapshot.hasError ? () => setState(_reload) : null,
            )
          else ...[
            if (data.hasFamily())
              OxwaldListTile(
                title: data.family.name,
                subtitle: 'Семья · ${data.family.members.length} участников',
                leading: const OxwaldIconTile(
                  icon: Icons.family_restroom_rounded,
                ),
                showChevron: true,
                onTap: () => _showGroup(
                  id: data.family.id,
                  name: data.family.name,
                  type: GroupType.GROUP_TYPE_FAMILY,
                  members: data.family.members,
                ),
              )
            else
              OxwaldListTile(
                title: 'Создать Семью',
                leading: const OxwaldIconTile(
                  icon: Icons.family_restroom_rounded,
                ),
                showChevron: true,
                onTap: _busy ? null : () => _create(family: true),
              ),
            for (final team in data.teams)
              OxwaldListTile(
                title: team.name,
                subtitle: 'Команда · ${team.members.length} участников',
                leading: const OxwaldIconTile(icon: Icons.group_outlined),
                showChevron: true,
                onTap: () => _showGroup(
                  id: team.id,
                  name: team.name,
                  type: GroupType.GROUP_TYPE_TEAM,
                  members: team.members,
                ),
              ),
            OxwaldListTile(
              title: 'Создать Команду',
              leading: const OxwaldIconTile(icon: Icons.group_add_outlined),
              showChevron: true,
              onTap: _busy ? null : () => _create(family: false),
            ),
            OxwaldListTile(
              title: 'Ввести код приглашения',
              leading: const OxwaldIconTile(icon: Icons.qr_code_rounded),
              showChevron: true,
              onTap: _busy ? null : _accept,
            ),
          ],
        ],
      );
    },
  );
}

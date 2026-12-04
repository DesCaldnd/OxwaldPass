import 'dart:convert';

import 'package:grpc/grpc.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import '../../core/pass_api.dart';
import '../../shell/hub_catalog.dart';

abstract interface class FeedDataSource {
  Stream<proto.Notification> notifications(DateTime since);
  Future<void> markRead(List<String> ids);
  Future<bool> execute(String notificationId, String buttonId);
  Future<List<proto.AppManifest>> apps();
  Future<List<proto.AutomationRule>> rules();
  Future<proto.AutomationRule> saveRule(proto.AutomationRule rule);
  Future<bool> open(proto.AppManifest app, String link);
}

class GrpcFeedDataSource implements FeedDataSource {
  GrpcFeedDataSource(this._api)
    : _notify = proto.NotifyServiceClient(_api.grpcChannel),
      _actions = proto.ActionServiceClient(_api.grpcChannel),
      _apps = proto.AppsServiceClient(_api.grpcChannel),
      _catalog = PassHubCatalog(_api);

  final PassApi _api;
  final proto.NotifyServiceClient _notify;
  final proto.ActionServiceClient _actions;
  final proto.AppsServiceClient _apps;
  final HubCatalog _catalog;

  CallOptions get _options => _api.grpcOptions.mergedWith(
    CallOptions(timeout: const Duration(seconds: 15)),
  );

  @override
  Stream<proto.Notification> notifications(DateTime since) => _notify
      .subscribeNotifications(
        proto.SubscribeNotificationsRequest(
          since: proto.Timestamp.fromDateTime(since),
        ),
        options: _api.grpcOptions,
      )
      .where((event) => event.hasNotification())
      .map((event) => event.notification);

  @override
  Future<void> markRead(List<String> ids) async {
    await _notify.markRead(
      proto.MarkReadRequest(notificationIds: ids),
      options: _options,
    );
  }

  @override
  Future<bool> execute(String notificationId, String buttonId) async {
    final response = await _notify.executeNotificationAction(
      proto.ExecuteNotificationActionRequest(
        notificationId: notificationId,
        buttonId: buttonId,
      ),
      options: _options,
    );
    return response.dispatched;
  }

  @override
  Future<List<proto.AppManifest>> apps() async {
    final response = await _apps.listApps(
      proto.ListAppsRequest(tierFilter: proto.AppTier.APP_TIER_ECOSYSTEM),
      options: _options,
    );
    return response.apps;
  }

  @override
  Future<List<proto.AutomationRule>> rules() async {
    final response = await _actions.listMyRules(
      proto.ListMyRulesRequest(),
      options: _options,
    );
    return response.rules;
  }

  @override
  Future<proto.AutomationRule> saveRule(proto.AutomationRule rule) async {
    final response = await _actions.upsertRule(
      proto.UpsertRuleRequest(rule: rule),
      options: _options,
    );
    return response.rule;
  }

  @override
  Future<bool> open(proto.AppManifest app, String link) => link.isEmpty
      ? _catalog.openApp(app)
      : _catalog.openActivity(
          app,
          proto.ActivityCard(appId: app.appId, deepLink: link),
        );
}

String? notificationActionLink(
  proto.AppManifest app,
  proto.NotificationActionButton button,
) {
  if (button.deepLink.isNotEmpty) return button.deepLink;
  if (!app.supportedActions.any(
    (action) => action.actionId == button.actionId,
  )) {
    return null;
  }
  final scheme = app.uriScheme.toLowerCase();
  if (!RegExp(r'^oxwald-[a-z0-9]+(?:-[a-z0-9]+)*$').hasMatch(scheme)) {
    return null;
  }
  try {
    final raw = button.payloadJson.isEmpty ? '{}' : button.payloadJson;
    final payload = jsonDecode(raw);
    if (payload is! Map<String, Object?>) return null;
    return Uri(
      scheme: scheme,
      host: 'action',
      pathSegments: [button.actionId],
      queryParameters: {
        'payload': base64UrlEncode(utf8.encode(jsonEncode(payload))),
      },
    ).toString();
  } on FormatException {
    return null;
  }
}

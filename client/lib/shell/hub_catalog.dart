import 'dart:io';

import 'package:flutter/services.dart';
import 'package:oxwald_proto/oxwald_proto.dart';
import 'package:url_launcher/url_launcher.dart';

import '../core/pass_api.dart';

typedef CatalogApp = ({AppManifest manifest, bool installed, bool supported});

abstract interface class HubCatalog {
  Future<List<CatalogApp>> listApps();
  Future<List<ActivityCard>> listActivity();
  Future<bool> openApp(AppManifest app);
  Future<bool> openActivity(AppManifest app, ActivityCard card);
}

class PassHubCatalog implements HubCatalog {
  PassHubCatalog(this._api);

  final PassApi _api;
  static const _launchChannel = MethodChannel('ru.oxwald.pass/launch');
  static final _packagePattern = RegExp(r'^ru\.oxwald\.[a-zA-Z0-9._]+$');
  static final _schemePattern = RegExp(r'^oxwald-?[a-z0-9]+(?:-[a-z0-9]+)*$');
  late final _apps = AppsServiceClient(_api.grpcChannel);
  late final _activity = ActivityServiceClient(_api.grpcChannel);

  DevicePlatform get _platform => switch (Platform.operatingSystem) {
    'android' => DevicePlatform.DEVICE_PLATFORM_ANDROID,
    'windows' => DevicePlatform.DEVICE_PLATFORM_WINDOWS,
    'linux' => DevicePlatform.DEVICE_PLATFORM_LINUX,
    'macos' => DevicePlatform.DEVICE_PLATFORM_MACOS,
    _ => DevicePlatform.DEVICE_PLATFORM_UNSPECIFIED,
  };

  @override
  Future<List<CatalogApp>> listApps() async {
    final response = await _apps.listApps(
      ListAppsRequest(tierFilter: AppTier.APP_TIER_ECOSYSTEM),
      options: _api.grpcOptions,
    );
    final companions = response.apps.where(
      (app) =>
          app.appId != 'oxwald-pass' && app.androidPackage != 'ru.oxwald.pass',
    );
    return Future.wait(
      companions.map((app) async {
        final supported = app.platforms.contains(_platform);
        return (
          manifest: app,
          supported: supported,
          installed: supported && await _isInstalled(app),
        );
      }),
    );
  }

  @override
  Future<List<ActivityCard>> listActivity() async {
    final response = await _activity.listActiveCards(
      ListActiveCardsRequest(),
      options: _api.grpcOptions,
    );
    return response.cards;
  }

  Future<bool> _isInstalled(AppManifest app) async {
    try {
      if (Platform.isAndroid) return await _androidApp('isInstalled', app);
      final uri = _appUri(app);
      return uri != null && await canLaunchUrl(uri);
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  @override
  Future<bool> openApp(AppManifest app) async {
    if (Platform.isAndroid) return _androidApp('openApp', app);
    final uri = _appUri(app);
    return uri != null &&
        await launchUrl(uri, mode: LaunchMode.externalApplication);
  }

  @override
  Future<bool> openActivity(AppManifest app, ActivityCard card) async {
    if (app.appId != card.appId) return false;
    final appUri = _appUri(app);
    final cardUri = Uri.tryParse(card.deepLink);
    if (appUri == null ||
        cardUri == null ||
        cardUri.scheme != appUri.scheme ||
        cardUri.userInfo.isNotEmpty ||
        cardUri.hasPort) {
      return false;
    }
    if (Platform.isAndroid) {
      final package = app.androidPackage;
      if (!_packagePattern.hasMatch(package)) return false;
      return await _launchChannel.invokeMethod<bool>('openUri', {
            'packageName': package,
            'uri': cardUri.toString(),
          }) ??
          false;
    }
    return launchUrl(cardUri, mode: LaunchMode.externalApplication);
  }

  Future<bool> _androidApp(String method, AppManifest app) async {
    final package = app.androidPackage;
    if (!_packagePattern.hasMatch(package)) return false;
    return await _launchChannel.invokeMethod<bool>(method, {
          'packageName': package,
        }) ??
        false;
  }

  static Uri? _appUri(AppManifest app) {
    final scheme = app.uriScheme.trim().toLowerCase().replaceFirst(
      RegExp(r'(?:://|:)$'),
      '',
    );
    return _schemePattern.hasMatch(scheme)
        ? Uri(scheme: scheme, host: 'open')
        : null;
  }
}

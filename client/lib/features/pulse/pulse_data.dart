import 'package:grpc/grpc.dart';
import 'package:oxwald_proto/oxwald_proto.dart' as proto;

import '../../core/pass_api.dart';

enum PulsePeriod {
  week('Неделя'),
  month('Месяц'),
  year('Год');

  const PulsePeriod(this.label);

  final String label;

  List<PulseWindow> windows(DateTime now) {
    final today = now.toUtc();
    final tomorrow = DateTime.utc(today.year, today.month, today.day + 1);
    if (this == year) {
      return List.generate(12, (index) {
        final month = today.month - 11 + index;
        return PulseWindow(
          DateTime.utc(today.year, month),
          index == 11 ? tomorrow : DateTime.utc(today.year, month + 1),
        );
      });
    }

    final count = this == week ? 7 : 4;
    final size = this == week ? 1 : 7;
    return List.generate(count, (index) {
      final start = tomorrow.subtract(Duration(days: (count - index) * size));
      return PulseWindow(start, start.add(Duration(days: size)));
    });
  }
}

class PulseWindow {
  const PulseWindow(this.start, this.end);

  final DateTime start;
  final DateTime end;
}

abstract interface class PulseDataSource {
  Future<proto.GetMyGroupsResponse> groups();
  Future<List<proto.AppManifest>> apps();
  Future<List<proto.AppUsageBreakdown>> breakdown(
    PulseWindow window,
    String groupId,
  );
  Future<proto.QueryWrappedResponse> wrapped(int year, String groupId);
  Future<proto.GetStorageUsageResponse> quotas();
}

class GrpcPulseDataSource implements PulseDataSource {
  GrpcPulseDataSource(this._api)
    : _query = proto.PulseQueryServiceClient(_api.grpcChannel),
      _groups = proto.GroupsServiceClient(_api.grpcChannel),
      _apps = proto.AppsServiceClient(_api.grpcChannel);

  final PassApi _api;
  final proto.PulseQueryServiceClient _query;
  final proto.GroupsServiceClient _groups;
  final proto.AppsServiceClient _apps;

  CallOptions get _options => _api.grpcOptions.mergedWith(
    CallOptions(timeout: const Duration(seconds: 15)),
  );

  @override
  Future<proto.GetMyGroupsResponse> groups() =>
      _groups.getMyGroups(proto.GetMyGroupsRequest(), options: _options);

  @override
  Future<List<proto.AppManifest>> apps() async {
    final response = await _apps.listApps(
      proto.ListAppsRequest(),
      options: _options,
    );
    return response.apps;
  }

  @override
  Future<List<proto.AppUsageBreakdown>> breakdown(
    PulseWindow window,
    String groupId,
  ) async {
    final response = await _query.queryAppBreakdown(
      proto.QueryAppBreakdownRequest(
        groupId: groupId,
        from: proto.Timestamp.fromDateTime(window.start),
        // The server includes the UTC date of the upper bound.
        to: proto.Timestamp.fromDateTime(
          window.end.subtract(const Duration(microseconds: 1)),
        ),
      ),
      options: _options,
    );
    return response.apps;
  }

  @override
  Future<proto.QueryWrappedResponse> wrapped(int year, String groupId) =>
      _query.queryWrapped(
        proto.QueryWrappedRequest(year: year, groupId: groupId),
        options: _options,
      );

  @override
  Future<proto.GetStorageUsageResponse> quotas() =>
      _query.getStorageUsage(proto.GetStorageUsageRequest(), options: _options);
}

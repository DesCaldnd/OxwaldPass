import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oxwald_design/oxwald_design.dart';
import 'package:oxwald_pass/features/pulse/pulse_data.dart';
import 'package:oxwald_pass/features/pulse/pulse_screen.dart';
import 'package:oxwald_proto/oxwald_proto.dart';

class _Data implements PulseDataSource {
  final groupsRequested = <String>[];
  final wrappedGroups = <String>[];

  @override
  Future<GetMyGroupsResponse> groups() async => GetMyGroupsResponse(
    family: Family(id: 'family', name: 'Дом'),
  );

  @override
  Future<List<AppManifest>> apps() async => [
    AppManifest(
      appId: 'player',
      name: 'OxwaldPlayer',
      pulseViewSpec: PulseViewSpec(
        primaryMetrics: [
          PulseMetricDisplay(metricKey: 'play', title: 'Воспроизведение'),
        ],
      ),
    ),
  ];

  @override
  Future<List<AppUsageBreakdown>> breakdown(
    PulseWindow window,
    String groupId,
  ) async {
    groupsRequested.add(groupId);
    return [
      AppUsageBreakdown(
        appId: 'player',
        totalDurationSec: groupId == 'family' ? 120 : 60,
        metrics: [
          MetricAggregate(
            metricKey: 'play',
            kind: MetricKind.METRIC_KIND_DURATION_SEC,
            sum: 60,
          ),
        ],
      ),
    ];
  }

  @override
  Future<QueryWrappedResponse> wrapped(int year, String groupId) async {
    wrappedGroups.add(groupId);
    return QueryWrappedResponse(year: year);
  }

  @override
  Future<GetStorageUsageResponse> quotas() async => GetStorageUsageResponse();
}

void main() {
  test('uses continuous UTC buckets across month and year boundaries', () {
    final now = DateTime.utc(2027, 1, 2, 23);
    final week = PulsePeriod.week.windows(now);
    final month = PulsePeriod.month.windows(now);
    final year = PulsePeriod.year.windows(now);
    expect(week.first.start, DateTime.utc(2026, 12, 27));
    expect(month.last.end, DateTime.utc(2027, 1, 3));
    expect(year.first.start, DateTime.utc(2026, 2));
    for (final windows in [week, month, year]) {
      expect(windows.last.end, DateTime.utc(2027, 1, 3));
      for (var index = 1; index < windows.length; index++) {
        expect(windows[index - 1].end, windows[index].start);
      }
    }
  });

  testWidgets('loads scoped groups, metric details, period and Wrapped', (
    tester,
  ) async {
    final source = _Data();
    await tester.pumpWidget(
      MaterialApp(
        theme: OxwaldTheme.dark(accent: OxwaldAccents.id),
        home: Scaffold(body: PulseScreen.withSource(source: source)),
      ),
    );
    await tester.pumpAndSettle();
    expect(source.groupsRequested, everyElement(''));
    expect(find.text('Воспроизведение · 1 мин'), findsOneWidget);
    expect(find.byType(OxwaldStackedBarChart), findsOneWidget);

    await tester.tap(find.text('Личное').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Дом').last);
    await tester.pumpAndSettle();
    expect(source.groupsRequested.last, 'family');
    expect(find.text('2 мин'), findsOneWidget);

    final requestCount = source.groupsRequested.length;
    await tester.tap(find.text('Месяц'));
    await tester.pumpAndSettle();
    expect(source.groupsRequested.skip(requestCount), everyElement('family'));
    expect(source.groupsRequested.length - requestCount, 5);

    await tester.tap(find.text('Wrapped'));
    await tester.pumpAndSettle();
    expect(source.wrappedGroups, ['family']);
    expect(find.text('За этот год пока нет итогов'), findsOneWidget);
  });
}

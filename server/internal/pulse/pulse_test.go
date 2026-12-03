package pulse

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	pulsev1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/pulse/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type memAggKey struct {
	day       time.Time
	userID    uuid.UUID
	appID     string
	metricKey string
	groupID   uuid.UUID
}

// memStore is a faithful in-memory implementation of pulse.Store for unit testing.
type memStore struct {
	mu     sync.Mutex
	events map[uuid.UUID]EventRecord
	aggs   map[memAggKey]*DailyAggRecord
	quotas map[string]QuotaConfig // key = scopeType + ":" + scopeID
}

func newMemStore() *memStore {
	return &memStore{
		events: make(map[uuid.UUID]EventRecord),
		aggs:   make(map[memAggKey]*DailyAggRecord),
		quotas: make(map[string]QuotaConfig),
	}
}

func (m *memStore) seedRawEventWithoutAgg(ev EventRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events[ev.EventID] = ev
}

func (m *memStore) rawEventCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

func (m *memStore) IngestEvents(_ context.Context, events []EventRecord) (IngestResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var res IngestResult
	for _, ev := range events {
		if _, exists := m.events[ev.EventID]; exists {
			res.Deduplicated++
			continue
		}
		m.events[ev.EventID] = ev
		res.Accepted++

		groupID := ZeroGroupID
		if ev.GroupID != nil {
			groupID = *ev.GroupID
		}
		k := memAggKey{
			day:       ev.OccurredAt.UTC().Truncate(24 * time.Hour),
			userID:    ev.UserID,
			appID:     ev.AppID,
			metricKey: ev.MetricKey,
			groupID:   groupID,
		}
		a, ok := m.aggs[k]
		if !ok {
			a = &DailyAggRecord{
				Day:       k.day,
				UserID:    k.userID,
				AppID:     k.appID,
				MetricKey: k.metricKey,
				GroupID:   k.groupID,
				MinVal:    ev.NumValue,
				MaxVal:    ev.NumValue,
				TopLabels: make(map[string]int64),
			}
			m.aggs[k] = a
		}
		a.SumVal += ev.NumValue
		a.CountVal++
		if ev.NumValue < a.MinVal {
			a.MinVal = ev.NumValue
		}
		if ev.NumValue > a.MaxVal {
			a.MaxVal = ev.NumValue
		}
		if ev.StrValue != "" {
			a.TopLabels[ev.StrValue]++
		}
	}
	return res, nil
}

func (m *memStore) QueryDailyAggs(_ context.Context, filter AggQueryFilter) ([]DailyAggRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	keySet := make(map[string]struct{}, len(filter.MetricKeys))
	for _, mk := range filter.MetricKeys {
		keySet[mk] = struct{}{}
	}
	fromDay := filter.From.UTC().Truncate(24 * time.Hour)
	toDay := filter.To.UTC().Truncate(24 * time.Hour)

	var out []DailyAggRecord
	for _, a := range m.aggs {
		if filter.GroupID != nil && *filter.GroupID != uuid.Nil {
			if a.GroupID != *filter.GroupID {
				continue
			}
		} else if a.UserID != filter.UserID {
			continue
		}
		if filter.AppID != "" && a.AppID != filter.AppID {
			continue
		}
		if !filter.From.IsZero() && a.Day.Before(fromDay) {
			continue
		}
		if !filter.To.IsZero() && a.Day.After(toDay) {
			continue
		}
		if len(keySet) > 0 {
			if _, ok := keySet[a.MetricKey]; !ok {
				continue
			}
		}
		cp := *a
		cp.TopLabels = make(map[string]int64, len(a.TopLabels))
		for k, v := range a.TopLabels {
			cp.TopLabels[k] = v
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Day.Equal(out[j].Day) {
			return out[i].Day.Before(out[j].Day)
		}
		if out[i].AppID != out[j].AppID {
			return out[i].AppID < out[j].AppID
		}
		return out[i].MetricKey < out[j].MetricKey
	})
	return out, nil
}

func (m *memStore) QueryRawTimeSeries(_ context.Context, filter TimeSeriesFilter) ([]TimeSeriesBucket, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	bucketMap := make(map[time.Time]*TimeSeriesBucket)
	var kind string
	for _, ev := range m.events {
		if filter.GroupID != nil && *filter.GroupID != uuid.Nil {
			if ev.GroupID == nil || *ev.GroupID != *filter.GroupID {
				continue
			}
		} else if ev.UserID != filter.UserID {
			continue
		}
		if filter.AppID != "" && ev.AppID != filter.AppID {
			continue
		}
		if filter.MetricKey != "" && ev.MetricKey != filter.MetricKey {
			continue
		}
		if !filter.From.IsZero() && ev.OccurredAt.Before(filter.From) {
			continue
		}
		if !filter.To.IsZero() && ev.OccurredAt.After(filter.To) {
			continue
		}
		matchedTags := true
		for tk, tv := range filter.TagFilters {
			if ev.Tags[tk] != tv {
				matchedTags = false
				break
			}
		}
		if !matchedTags {
			continue
		}
		var bStart time.Time
		switch filter.Bucket {
		case "hour":
			bStart = ev.OccurredAt.UTC().Truncate(time.Hour)
		case "week":
			bStart = alignToBucket(ev.OccurredAt, pulsev1.TimeBucket_TIME_BUCKET_WEEK)
		case "month":
			bStart = alignToBucket(ev.OccurredAt, pulsev1.TimeBucket_TIME_BUCKET_MONTH)
		default:
			bStart = ev.OccurredAt.UTC().Truncate(24 * time.Hour)
		}
		b, ok := bucketMap[bStart]
		if !ok {
			b = &TimeSeriesBucket{BucketStart: bStart}
			bucketMap[bStart] = b
		}
		b.Value += ev.NumValue
		b.Count++
		kind = ev.Kind
	}

	out := make([]TimeSeriesBucket, 0, len(bucketMap))
	for _, b := range bucketMap {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BucketStart.Before(out[j].BucketStart) })
	return out, kind, nil
}

func (m *memStore) GetMetricKinds(_ context.Context, userID uuid.UUID, appID string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string)
	for _, ev := range m.events {
		if ev.UserID != userID {
			continue
		}
		if appID != "" && ev.AppID != appID {
			continue
		}
		out[ev.AppID+"\x00"+ev.MetricKey] = ev.Kind
	}
	return out, nil
}

func (m *memStore) ListQuotas(_ context.Context) ([]QuotaConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]QuotaConfig, 0, len(m.quotas))
	for _, q := range m.quotas {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ScopeType != out[j].ScopeType {
			return out[i].ScopeType < out[j].ScopeType
		}
		return out[i].ScopeID < out[j].ScopeID
	})
	return out, nil
}

func (m *memStore) UpsertQuota(_ context.Context, scopeType, scopeID string, maxBytes int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quotas[scopeType+":"+scopeID] = QuotaConfig{
		ScopeType: scopeType,
		ScopeID:   scopeID,
		MaxBytes:  maxBytes,
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

func (m *memStore) GetGlobalUsageBytes(_ context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total int64
	for _, ev := range m.events {
		total += int64(ev.PayloadBytes)
	}
	return total, nil
}

func (m *memStore) ListAppUsageBytes(_ context.Context, appIDFilter string) ([]ScopeUsage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	totals := make(map[string]int64)
	for _, ev := range m.events {
		if appIDFilter != "" && ev.AppID != appIDFilter {
			continue
		}
		totals[ev.AppID] += int64(ev.PayloadBytes)
	}
	out := make([]ScopeUsage, 0, len(totals))
	for k, v := range totals {
		out = append(out, ScopeUsage{ScopeID: k, UsedBytes: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ScopeID < out[j].ScopeID })
	return out, nil
}

func (m *memStore) ListUserUsageBytes(_ context.Context) ([]ScopeUsage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	totals := make(map[string]int64)
	for _, ev := range m.events {
		totals[ev.UserID.String()] += int64(ev.PayloadBytes)
	}
	out := make([]ScopeUsage, 0, len(totals))
	for k, v := range totals {
		out = append(out, ScopeUsage{ScopeID: k, UsedBytes: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ScopeID < out[j].ScopeID })
	return out, nil
}

func (m *memStore) GetUserUsageBytes(_ context.Context, userID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total int64
	for _, ev := range m.events {
		if ev.UserID == userID {
			total += int64(ev.PayloadBytes)
		}
	}
	return total, nil
}

func (m *memStore) PruneScope(_ context.Context, scopeType, scopeID string, targetBytes int64) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var matched []EventRecord
	var currentBytes int64
	for _, ev := range m.events {
		switch scopeType {
		case ScopeUser:
			if ev.UserID.String() != scopeID {
				continue
			}
		case ScopeApp:
			if ev.AppID != scopeID {
				continue
			}
		case ScopeGlobal:
		}
		matched = append(matched, ev)
		currentBytes += int64(ev.PayloadBytes)
	}

	if currentBytes < targetBytes {
		return 0, 0, nil
	}

	// Sort oldest first: ORDER BY occurred_at ASC, event_id ASC
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].OccurredAt.Equal(matched[j].OccurredAt) {
			return matched[i].OccurredAt.Before(matched[j].OccurredAt)
		}
		return matched[i].EventID.String() < matched[j].EventID.String()
	})

	var toDelete []EventRecord
	var freed int64
	remaining := currentBytes
	for _, ev := range matched {
		if remaining < targetBytes {
			break
		}
		toDelete = append(toDelete, ev)
		remaining -= int64(ev.PayloadBytes)
		freed += int64(ev.PayloadBytes)
	}

	// Ensure daily agg exists for each bucket without double-counting already aggregated buckets.
	missingAggs := make(map[memAggKey]*DailyAggRecord)
	for _, ev := range toDelete {
		groupID := ZeroGroupID
		if ev.GroupID != nil {
			groupID = *ev.GroupID
		}
		k := memAggKey{
			day:       ev.OccurredAt.UTC().Truncate(24 * time.Hour),
			userID:    ev.UserID,
			appID:     ev.AppID,
			metricKey: ev.MetricKey,
			groupID:   groupID,
		}
		if _, alreadyExists := m.aggs[k]; !alreadyExists {
			a, ok := missingAggs[k]
			if !ok {
				a = &DailyAggRecord{
					Day:       k.day,
					UserID:    k.userID,
					AppID:     k.appID,
					MetricKey: k.metricKey,
					GroupID:   k.groupID,
					MinVal:    ev.NumValue,
					MaxVal:    ev.NumValue,
					TopLabels: make(map[string]int64),
				}
				missingAggs[k] = a
			}
			a.SumVal += ev.NumValue
			a.CountVal++
			if ev.NumValue < a.MinVal {
				a.MinVal = ev.NumValue
			}
			if ev.NumValue > a.MaxVal {
				a.MaxVal = ev.NumValue
			}
			if ev.StrValue != "" {
				a.TopLabels[ev.StrValue]++
			}
		}
		delete(m.events, ev.EventID)
	}
	for k, a := range missingAggs {
		m.aggs[k] = a
	}

	return int64(len(toDelete)), freed, nil
}

func TestIngestBatchValidationAndDeduplication(t *testing.T) {
	store := newMemStore()
	pruner := NewPruner(store, QuotaDefaults{GlobalBytes: 10 << 20, AppBytes: 5 << 20, UserBytes: 5 << 20}, time.Minute)
	svc := NewService(store, pruner, WithSyncPrune(true))

	userID := uuid.New()
	ecoCtx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-music", Tier: TierEcosystem})
	extCtx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "third-party", Tier: "EXTERNAL"})

	// 1. Non-ECOSYSTEM tier rejected
	if _, err := svc.IngestBatch(extCtx, &pulsev1.IngestBatchRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for EXTERNAL tier, got %v", err)
	}

	// 2. >500 events batch rejected
	tooMany := make([]*pulsev1.PulseEvent, MaxBatchEvents+1)
	if _, err := svc.IngestBatch(ecoCtx, &pulsev1.IngestBatchRequest{Events: tooMany}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for >500 events, got %v", err)
	}

	// 3. Valid events + invalid events (>4KB payload, >8 tags, bad event_id)
	ev1ID := uuid.New().String()
	ev2ID := uuid.New().String()
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	tooManyTags := map[string]string{
		"k1": "v", "k2": "v", "k3": "v", "k4": "v",
		"k5": "v", "k6": "v", "k7": "v", "k8": "v", "k9": "v",
	}
	resp, err := svc.IngestBatch(ecoCtx, &pulsev1.IngestBatchRequest{
		Events: []*pulsev1.PulseEvent{
			{
				EventId:    ev1ID,
				AppId:      "oxwald-music",
				MetricKey:  "listen_duration_sec",
				Kind:       pulsev1.MetricKind_METRIC_KIND_DURATION_SEC,
				NumValue:   180,
				StrValue:   "synthwave",
				Tags:       map[string]string{"source": "desktop"},
				OccurredAt: timestamppb.New(now),
			},
			{
				EventId:    ev2ID,
				AppId:      "oxwald-music",
				MetricKey:  "listen_duration_sec",
				Kind:       pulsev1.MetricKind_METRIC_KIND_DURATION_SEC,
				NumValue:   240,
				StrValue:   "synthwave",
				Tags:       map[string]string{"source": "mobile"},
				OccurredAt: timestamppb.New(now.Add(time.Hour)),
			},
			{
				// Oversized > 4KB
				EventId:   uuid.New().String(),
				AppId:     "oxwald-music",
				MetricKey: "huge_event",
				StrValue:  strings.Repeat("x", MaxEventPayloadBytes+100),
			},
			{
				// > 8 tags
				EventId:   uuid.New().String(),
				AppId:     "oxwald-music",
				MetricKey: "too_many_tags",
				Tags:      tooManyTags,
			},
			{
				// Invalid UUID
				EventId:   "not-a-uuid",
				AppId:     "oxwald-music",
				MetricKey: "bad_id",
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestBatch failed: %v", err)
	}
	if resp.Accepted != 2 || resp.Deduplicated != 0 || resp.Rejected != 3 {
		t.Fatalf("unexpected counts: accepted=%d dedup=%d rejected=%d", resp.Accepted, resp.Deduplicated, resp.Rejected)
	}

	// 4. Re-ingest ev1ID -> deduplicated, must NOT double-count in pulse_daily_agg!
	resp2, err := svc.IngestBatch(ecoCtx, &pulsev1.IngestBatchRequest{
		Events: []*pulsev1.PulseEvent{
			{
				EventId:    ev1ID,
				AppId:      "oxwald-music",
				MetricKey:  "listen_duration_sec",
				Kind:       pulsev1.MetricKind_METRIC_KIND_DURATION_SEC,
				NumValue:   180,
				OccurredAt: timestamppb.New(now),
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestBatch dedup call failed: %v", err)
	}
	if resp2.Accepted != 0 || resp2.Deduplicated != 1 {
		t.Fatalf("expected accepted=0 dedup=1, got accepted=%d dedup=%d", resp2.Accepted, resp2.Deduplicated)
	}

	// Verify QuerySummary reflects sum = 420 (not 600!)
	sumResp, err := svc.QuerySummary(ecoCtx, &pulsev1.QuerySummaryRequest{
		AppId: "oxwald-music",
		From:  timestamppb.New(now.Add(-24 * time.Hour)),
		To:    timestamppb.New(now.Add(24 * time.Hour)),
	})
	if err != nil {
		t.Fatalf("QuerySummary failed: %v", err)
	}
	if len(sumResp.Aggregates) != 1 {
		t.Fatalf("expected 1 aggregate, got %d", len(sumResp.Aggregates))
	}
	agg := sumResp.Aggregates[0]
	if agg.Sum != 420 || agg.Count != 2 || agg.Min != 180 || agg.Max != 240 || agg.TopLabel != "synthwave" {
		t.Fatalf("unexpected aggregate: %+v", agg)
	}
}

func TestThreeLevelQuotaPrunerPreservesDailyAggregates(t *testing.T) {
	store := newMemStore()
	// Configure tight 3-level limits simultaneously:
	// USER limit = 1000 bytes (90% = 900, 75% = 750)
	// APP limit  = 1400 bytes (90% = 1260, 75% = 1050)
	// GLOBAL limit = 2000 bytes (90% = 1800, 75% = 1500)
	pruner := NewPruner(store, QuotaDefaults{
		GlobalBytes: 2000,
		AppBytes:    1400,
		UserBytes:   1000,
	}, time.Minute)
	svc := NewService(store, pruner, WithLargeBatchThreshold(9999))

	ctx := context.Background()
	// Also test live SetQuota & GetQuotas without restart
	if err := svc.SetQuota(ctx, ScopeGlobal, GlobalScopeID, 2000); err != nil {
		t.Fatalf("SetQuota global: %v", err)
	}
	if err := svc.SetQuota(ctx, ScopeApp, "app-a", 1400); err != nil {
		t.Fatalf("SetQuota app-a: %v", err)
	}
	quotas, err := svc.GetQuotas(ctx)
	if err != nil || len(quotas) != 2 {
		t.Fatalf("expected 2 live quotas, got %d (err=%v)", len(quotas), err)
	}

	user1 := uuid.New()
	user2 := uuid.New()
	user3 := uuid.New()
	baseTime := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)

	ingestN := func(uid uuid.UUID, appID string, count int, payloadPad int, startOffsetHours int) {
		uCtx := WithCaller(ctx, Caller{UserID: uid, AppID: appID, Tier: TierEcosystem})
		events := make([]*pulsev1.PulseEvent, 0, count)
		for i := 0; i < count; i++ {
			events = append(events, &pulsev1.PulseEvent{
				EventId:    uuid.New().String(),
				AppId:      appID,
				MetricKey:  "duration_sec",
				Kind:       pulsev1.MetricKind_METRIC_KIND_DURATION_SEC,
				NumValue:   10,
				StrValue:   strings.Repeat("a", payloadPad),
				OccurredAt: timestamppb.New(baseTime.Add(time.Duration(startOffsetHours+i) * time.Hour)),
			})
		}
		resp, err := svc.IngestBatch(uCtx, &pulsev1.IngestBatchRequest{Events: events})
		if err != nil || resp.Accepted != uint32(count) {
			t.Fatalf("ingest failed for %s/%s: resp=%+v err=%v", uid, appID, resp, err)
		}
	}

	// Each event with payloadPad=60 is ~200 bytes.
	// user1 in app-a: 6 events (~1200 bytes) -> exceeds USER limit (1000 * 0.90 = 900)
	ingestN(user1, "app-a", 6, 60, 0)
	// user2 in app-a: 4 events (~800 bytes) -> under USER limit, but app-a after user1 pruning (~600 + 800 = 1400) exceeds APP limit (1400 * 0.90 = 1260)
	ingestN(user2, "app-a", 4, 60, 24)
	// user3 in app-b: 4 events (~800 bytes) -> under USER & APP limits, but GLOBAL after user+app pruning (~1000 + 800 = 1800..2000)
	// Add 1 more event for user3 (total 5 -> ~1000 bytes, wait user3 limit is 1000 so set user3 quota to 1200 to isolate GLOBAL trigger!)
	if err := svc.SetQuota(ctx, ScopeUser, user3.String(), 1500); err != nil {
		t.Fatalf("SetQuota user3: %v", err)
	}
	ingestN(user3, "app-b", 5, 60, 48)

	// Record expected daily aggregate totals BEFORE pruning
	checkSummary := func(uid uuid.UUID, appID string, expectedSum float64, expectedCount uint64) {
		t.Helper()
		uCtx := WithCaller(ctx, Caller{UserID: uid, AppID: appID, Tier: TierEcosystem})
		res, err := svc.QuerySummary(uCtx, &pulsev1.QuerySummaryRequest{AppId: appID})
		if err != nil {
			t.Fatalf("QuerySummary failed: %v", err)
		}
		if len(res.Aggregates) != 1 {
			t.Fatalf("expected 1 aggregate for %s/%s, got %d", uid, appID, len(res.Aggregates))
		}
		if res.Aggregates[0].Sum != expectedSum || res.Aggregates[0].Count != expectedCount {
			t.Fatalf("aggregate mismatch for %s/%s: got sum=%v count=%d, want sum=%v count=%d",
				uid, appID, res.Aggregates[0].Sum, res.Aggregates[0].Count, expectedSum, expectedCount)
		}
	}

	checkSummary(user1, "app-a", 60, 6)
	checkSummary(user2, "app-a", 40, 4)
	checkSummary(user3, "app-b", 50, 5)

	// Run 3-level PruneNow!
	report, err := pruner.PruneNow(ctx)
	if err != nil {
		t.Fatalf("PruneNow failed: %v", err)
	}
	if report.TotalDeleted == 0 {
		t.Fatalf("expected pruning to delete old raw events, got 0")
	}

	// Verify all 3 scopes triggered in order USER -> APP -> GLOBAL
	var seenOrder []string
	for _, a := range report.Actions {
		seenOrder = append(seenOrder, a.ScopeType)
	}
	if len(seenOrder) < 3 || seenOrder[0] != ScopeUser || seenOrder[1] != ScopeApp || seenOrder[2] != ScopeGlobal {
		t.Fatalf("expected prune order [USER APP GLOBAL], got %v (report=%+v)", seenOrder, report)
	}

	// Verify post-prune usage is strictly below 75% of EVERY level's limit
	user1Used, _ := store.GetUserUsageBytes(ctx, user1)
	if user1Used >= int64(float64(1000)*LowWatermarkRatio) {
		t.Fatalf("user1 usage %d not below 75%% of 1000", user1Used)
	}
	appAUsages, _ := store.ListAppUsageBytes(ctx, "app-a")
	if len(appAUsages) > 0 && appAUsages[0].UsedBytes >= int64(float64(1400)*LowWatermarkRatio) {
		t.Fatalf("app-a usage %d not below 75%% of 1400", appAUsages[0].UsedBytes)
	}
	globalUsed, _ := store.GetGlobalUsageBytes(ctx)
	if globalUsed >= int64(float64(2000)*LowWatermarkRatio) {
		t.Fatalf("global usage %d not below 75%% of 2000", globalUsed)
	}

	// CRITICAL: Verify pulse_daily_agg totals are 100% PRESERVED after raw events were pruned!
	checkSummary(user1, "app-a", 60, 6)
	checkSummary(user2, "app-a", 40, 4)
	checkSummary(user3, "app-b", 50, 5)

	// Also verify unaggregated raw events seeded directly get aggregated BEFORE deletion
	unaggUser := uuid.New()
	if err := svc.SetQuota(ctx, ScopeUser, unaggUser.String(), 300); err != nil {
		t.Fatalf("SetQuota unaggUser: %v", err)
	}
	store.seedRawEventWithoutAgg(EventRecord{
		EventID:      uuid.New(),
		UserID:       unaggUser,
		AppID:        "app-c",
		MetricKey:    "raw_only_metric",
		Kind:         "COUNTER",
		NumValue:     42,
		PayloadBytes: 290, // > 90% of 300
		OccurredAt:   baseTime,
	})
	if _, err := pruner.PruneNow(ctx); err != nil {
		t.Fatalf("PruneNow for unaggUser: %v", err)
	}
	checkSummary(unaggUser, "app-c", 42, 1)
}

func TestPulseQueryEndpointsAndStorageUsage(t *testing.T) {
	store := newMemStore()
	pruner := NewPruner(store, QuotaDefaults{GlobalBytes: 10000, AppBytes: 5000, UserBytes: 5000}, time.Minute)
	svc := NewService(store, pruner, WithLargeBatchThreshold(9999))

	userID := uuid.New()
	musicCtx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-music", Tier: TierEcosystem})
	notesCtx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-notes", Tier: TierEcosystem})

	day1 := time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 3, 11, 14, 0, 0, 0, time.UTC)

	_, err := svc.IngestBatch(musicCtx, &pulsev1.IngestBatchRequest{
		Events: []*pulsev1.PulseEvent{
			{
				EventId:    uuid.New().String(),
				AppId:      "oxwald-music",
				MetricKey:  "listen_duration_sec",
				Kind:       pulsev1.MetricKind_METRIC_KIND_DURATION_SEC,
				NumValue:   300,
				StrValue:   "ambient",
				Tags:       map[string]string{"env": "home"},
				OccurredAt: timestamppb.New(day1),
			},
			{
				EventId:    uuid.New().String(),
				AppId:      "oxwald-music",
				MetricKey:  "listen_duration_sec",
				Kind:       pulsev1.MetricKind_METRIC_KIND_DURATION_SEC,
				NumValue:   600,
				StrValue:   "ambient",
				Tags:       map[string]string{"env": "work"},
				OccurredAt: timestamppb.New(day2),
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest music: %v", err)
	}

	_, err = svc.IngestBatch(notesCtx, &pulsev1.IngestBatchRequest{
		Events: []*pulsev1.PulseEvent{
			{
				EventId:    uuid.New().String(),
				AppId:      "oxwald-notes",
				MetricKey:  "notes_created",
				Kind:       pulsev1.MetricKind_METRIC_KIND_COUNT,
				NumValue:   5,
				OccurredAt: timestamppb.New(day1),
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest notes: %v", err)
	}

	// QueryTimeSeries (daily from daily_agg)
	tsResp, err := svc.QueryTimeSeries(musicCtx, &pulsev1.QueryTimeSeriesRequest{
		AppId:     "oxwald-music",
		MetricKey: "listen_duration_sec",
		Bucket:    pulsev1.TimeBucket_TIME_BUCKET_DAY,
		From:      timestamppb.New(day1.Add(-time.Hour)),
		To:        timestamppb.New(day2.Add(time.Hour)),
	})
	if err != nil {
		t.Fatalf("QueryTimeSeries daily: %v", err)
	}
	if len(tsResp.Points) != 2 || tsResp.Points[0].Value != 300 || tsResp.Points[1].Value != 600 {
		t.Fatalf("unexpected daily time series points: %+v", tsResp.Points)
	}

	// QueryTimeSeries with tag filter (raw events)
	tsTagResp, err := svc.QueryTimeSeries(musicCtx, &pulsev1.QueryTimeSeriesRequest{
		AppId:      "oxwald-music",
		MetricKey:  "listen_duration_sec",
		Bucket:     pulsev1.TimeBucket_TIME_BUCKET_HOUR,
		TagFilters: map[string]string{"env": "work"},
	})
	if err != nil {
		t.Fatalf("QueryTimeSeries tag filtered: %v", err)
	}
	if len(tsTagResp.Points) != 1 || tsTagResp.Points[0].Value != 600 {
		t.Fatalf("unexpected tag-filtered points: %+v", tsTagResp.Points)
	}

	// QueryAppBreakdown
	bdResp, err := svc.QueryAppBreakdown(musicCtx, &pulsev1.QueryAppBreakdownRequest{
		From: timestamppb.New(day1.Add(-24 * time.Hour)),
		To:   timestamppb.New(day2.Add(24 * time.Hour)),
	})
	if err != nil {
		t.Fatalf("QueryAppBreakdown: %v", err)
	}
	if len(bdResp.Apps) != 2 {
		t.Fatalf("expected 2 apps in breakdown, got %d", len(bdResp.Apps))
	}
	if bdResp.Apps[0].AppId != "oxwald-music" || bdResp.Apps[0].TotalDurationSec != 900 {
		t.Fatalf("unexpected top app breakdown: %+v", bdResp.Apps[0])
	}

	// QueryWrapped (March 2026)
	wResp, err := svc.QueryWrapped(musicCtx, &pulsev1.QueryWrappedRequest{Year: 2026, Month: 3})
	if err != nil {
		t.Fatalf("QueryWrapped: %v", err)
	}
	if len(wResp.Highlights) != 2 || len(wResp.TopApps) != 2 {
		t.Fatalf("unexpected wrapped response: %+v", wResp)
	}

	// GetStorageUsage
	usageResp, err := svc.GetStorageUsage(musicCtx, &pulsev1.GetStorageUsageRequest{})
	if err != nil {
		t.Fatalf("GetStorageUsage: %v", err)
	}
	if usageResp.Global.UsedBytes <= 0 || usageResp.Global.LimitBytes != 10000 {
		t.Fatalf("unexpected global usage: %+v", usageResp.Global)
	}
	if len(usageResp.PerApp) != 2 {
		t.Fatalf("expected 2 per-app usage entries, got %d", len(usageResp.PerApp))
	}
	if usageResp.PerUser.ScopeId != userID.String() || usageResp.PerUser.UsedBytes != usageResp.Global.UsedBytes {
		t.Fatalf("unexpected per-user usage: %+v", usageResp.PerUser)
	}
}

func TestLargeBatchTriggersPruner(t *testing.T) {
	store := newMemStore()
	pruner := NewPruner(store, QuotaDefaults{GlobalBytes: 1000, AppBytes: 1000, UserBytes: 1000}, time.Minute)
	svc := NewService(store, pruner, WithLargeBatchThreshold(5), WithSyncPrune(true))

	userID := uuid.New()
	ctx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-app", Tier: TierEcosystem})

	events := make([]*pulsev1.PulseEvent, 0, 8)
	base := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		events = append(events, &pulsev1.PulseEvent{
			EventId:    uuid.New().String(),
			AppId:      "oxwald-app",
			MetricKey:  fmt.Sprintf("m_%d", i%2),
			Kind:       pulsev1.MetricKind_METRIC_KIND_COUNT,
			NumValue:   1,
			StrValue:   strings.Repeat("z", 60),
			OccurredAt: timestamppb.New(base.Add(time.Duration(i) * time.Minute)),
		})
	}
	resp, err := svc.IngestBatch(ctx, &pulsev1.IngestBatchRequest{Events: events})
	if err != nil || resp.Accepted != 8 {
		t.Fatalf("ingest failed: resp=%+v err=%v", resp, err)
	}

	used, _ := store.GetUserUsageBytes(ctx, userID)
	if used >= int64(float64(1000)*LowWatermarkRatio) {
		t.Fatalf("expected post-batch pruner to drop usage below 750, got %d (raw events=%d)", used, store.rawEventCount())
	}
}

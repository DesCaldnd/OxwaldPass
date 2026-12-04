package pulse

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	pulsev1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/pulse/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	MaxBatchEvents       = 500
	MaxEventPayloadBytes = 4096
	MaxEventTags         = 8
	LargeBatchThreshold  = 50
	TierEcosystem        = "ECOSYSTEM"
)

// Caller represents the authenticated principal invoking Pulse RPCs.
type Caller struct {
	UserID   uuid.UUID
	AppID    string
	DeviceID uuid.UUID
	Tier     string // ECOSYSTEM or EXTERNAL
	IsOwner  bool
}

type callerCtxKey struct{}

// WithCaller attaches an authenticated Caller to ctx.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerCtxKey{}, c)
}

// CallerFromContext extracts the authenticated Caller from ctx.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerCtxKey{}).(Caller)
	return c, ok
}

// CallerExtractor allows cmd/server to plug in a custom JWT/interceptor extractor.
type CallerExtractor func(ctx context.Context) (Caller, error)

// Service implements both PulseIngestServiceServer and PulseQueryServiceServer.
type Service struct {
	pulsev1.UnimplementedPulseIngestServiceServer
	pulsev1.UnimplementedPulseQueryServiceServer

	store               Store
	pruner              *Pruner
	extractCaller       CallerExtractor
	largeBatchThreshold int
	asyncPrune          bool
	now                 func() time.Time
}

// Option configures a Pulse Service.
type Option func(*Service)

// WithCallerExtractor overrides how caller identity is extracted from context.
func WithCallerExtractor(fn CallerExtractor) Option {
	return func(s *Service) {
		if fn != nil {
			s.extractCaller = fn
		}
	}
}

// WithLargeBatchThreshold sets the accepted-event count that triggers post-ingest pruning.
func WithLargeBatchThreshold(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.largeBatchThreshold = n
		}
	}
}

// WithSyncPrune runs post-batch pruning synchronously (useful for deterministic tests).
func WithSyncPrune(sync bool) Option {
	return func(s *Service) {
		s.asyncPrune = !sync
	}
}

// WithClock overrides the service clock (useful for tests).
func WithClock(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// NewService constructs a Pulse Service implementing Ingest and Query gRPC servers.
func NewService(store Store, pruner *Pruner, opts ...Option) *Service {
	s := &Service{
		store:               store,
		pruner:              pruner,
		largeBatchThreshold: LargeBatchThreshold,
		asyncPrune:          true,
		now:                 func() time.Time { return time.Now().UTC() },
	}
	s.extractCaller = func(ctx context.Context) (Caller, error) {
		c, ok := CallerFromContext(ctx)
		if !ok || c.UserID == uuid.Nil {
			return Caller{}, status.Error(codes.Unauthenticated, "missing authenticated caller")
		}
		return c, nil
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Pruner returns the attached 3-level Quota Pruner.
func (s *Service) Pruner() *Pruner {
	return s.pruner
}

// GetQuotas exposes live quota configuration for admin endpoints.
func (s *Service) GetQuotas(ctx context.Context) ([]QuotaConfig, error) {
	if s.pruner == nil {
		return s.store.ListQuotas(ctx)
	}
	return s.pruner.GetQuotas(ctx)
}

// SetQuota updates a live quota limit without restarting the server.
func (s *Service) SetQuota(ctx context.Context, scopeType, scopeID string, maxBytes int64) error {
	if s.pruner == nil {
		return status.Error(codes.FailedPrecondition, "pruner not configured")
	}
	return s.pruner.SetQuota(ctx, scopeType, scopeID, maxBytes)
}

func (s *Service) requireEcosystemCaller(ctx context.Context) (Caller, error) {
	c, err := s.extractCaller(ctx)
	if err != nil {
		return Caller{}, err
	}
	if !strings.EqualFold(c.Tier, TierEcosystem) {
		return Caller{}, status.Error(codes.PermissionDenied, "Pulse is restricted to ECOSYSTEM tier apps")
	}
	return c, nil
}

// IngestBatch implements pulsev1.PulseIngestServiceServer.
func (s *Service) IngestBatch(ctx context.Context, req *pulsev1.IngestBatchRequest) (*pulsev1.IngestBatchResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	if len(req.Events) > MaxBatchEvents {
		return nil, status.Errorf(codes.InvalidArgument, "batch exceeds maximum of %d events", MaxBatchEvents)
	}
	if len(req.Events) == 0 {
		return &pulsev1.IngestBatchResponse{}, nil
	}

	now := s.now()
	valid := make([]EventRecord, 0, len(req.Events))
	var rejected uint32

	for _, ev := range req.Events {
		if ev == nil {
			rejected++
			continue
		}
		evID, err := uuid.Parse(strings.TrimSpace(ev.EventId))
		if err != nil || evID == uuid.Nil {
			rejected++
			continue
		}
		metricKey := strings.TrimSpace(ev.MetricKey)
		if metricKey == "" {
			rejected++
			continue
		}
		appID := strings.TrimSpace(ev.AppId)
		if appID == "" {
			appID = caller.AppID
		}
		if appID == "" {
			rejected++
			continue
		}
		if caller.AppID != "" && !caller.IsOwner && appID != caller.AppID {
			rejected++
			continue
		}
		if len(ev.Tags) > MaxEventTags {
			rejected++
			continue
		}

		var deviceID *uuid.UUID
		if rawDev := strings.TrimSpace(ev.DeviceId); rawDev != "" {
			parsed, err := uuid.Parse(rawDev)
			if err != nil {
				rejected++
				continue
			}
			deviceID = &parsed
		} else if caller.DeviceID != uuid.Nil {
			d := caller.DeviceID
			deviceID = &d
		}

		var groupID *uuid.UUID
		if rawGrp := strings.TrimSpace(ev.GroupId); rawGrp != "" {
			parsed, err := uuid.Parse(rawGrp)
			if err != nil {
				rejected++
				continue
			}
			groupID = &parsed
		}

		payloadBytes := estimatePayloadBytes(ev)
		if payloadBytes > MaxEventPayloadBytes {
			rejected++
			continue
		}

		occurredAt := now
		if ev.OccurredAt != nil && ev.OccurredAt.IsValid() {
			occurredAt = ev.OccurredAt.AsTime().UTC()
		}

		tagsCopy := make(map[string]string, len(ev.Tags))
		for k, v := range ev.Tags {
			tagsCopy[k] = v
		}

		valid = append(valid, EventRecord{
			EventID:      evID,
			UserID:       caller.UserID,
			AppID:        appID,
			DeviceID:     deviceID,
			GroupID:      groupID,
			MetricKey:    metricKey,
			Kind:         protoKindToDB(ev.Kind),
			NumValue:     ev.NumValue,
			StrValue:     ev.StrValue,
			Tags:         tagsCopy,
			PayloadBytes: payloadBytes,
			OccurredAt:   occurredAt,
			IngestedAt:   now,
		})
	}

	ingestRes, err := s.store.IngestEvents(ctx, valid)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "ingest pulse batch: %v", err)
	}

	if s.pruner != nil && int(ingestRes.Accepted) >= s.largeBatchThreshold {
		if s.asyncPrune {
			go func() {
				pruneCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_, _ = s.pruner.PruneNow(pruneCtx)
			}()
		} else {
			_, _ = s.pruner.PruneNow(ctx)
		}
	}

	return &pulsev1.IngestBatchResponse{
		Accepted:     ingestRes.Accepted,
		Deduplicated: ingestRes.Deduplicated,
		Rejected:     rejected,
	}, nil
}

// QuerySummary implements pulsev1.PulseQueryServiceServer.
func (s *Service) QuerySummary(ctx context.Context, req *pulsev1.QuerySummaryRequest) (*pulsev1.QuerySummaryResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		req = &pulsev1.QuerySummaryRequest{}
	}
	groupID, err := parseOptionalUUID(req.GroupId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid group_id: %v", err)
	}

	filter := AggQueryFilter{
		UserID:     caller.UserID,
		AppID:      strings.TrimSpace(req.AppId),
		GroupID:    groupID,
		From:       timestampOrZero(req.From),
		To:         timestampOrZero(req.To),
		MetricKeys: req.MetricKeys,
	}

	aggs, err := s.store.QueryDailyAggs(ctx, filter)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "query summary: %v", err)
	}
	kinds, _ := s.store.GetMetricKinds(ctx, caller.UserID, filter.AppID)

	return &pulsev1.QuerySummaryResponse{
		Aggregates: combineMetricAggregates(aggs, kinds),
	}, nil
}

// QueryTimeSeries implements pulsev1.PulseQueryServiceServer.
func (s *Service) QueryTimeSeries(ctx context.Context, req *pulsev1.QueryTimeSeriesRequest) (*pulsev1.QueryTimeSeriesResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || strings.TrimSpace(req.MetricKey) == "" {
		return nil, status.Error(codes.InvalidArgument, "metric_key is required")
	}
	groupID, err := parseOptionalUUID(req.GroupId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid group_id: %v", err)
	}

	bucket := req.Bucket
	if bucket == pulsev1.TimeBucket_TIME_BUCKET_UNSPECIFIED {
		bucket = pulsev1.TimeBucket_TIME_BUCKET_DAY
	}

	// Hourly buckets or tag-filtered queries require raw pulse_events.
	// Day/Week/Month queries without tag filters read from pulse_daily_agg so pruned
	// historical data remains intact.
	if bucket == pulsev1.TimeBucket_TIME_BUCKET_HOUR || len(req.TagFilters) > 0 {
		buckets, dbKind, err := s.store.QueryRawTimeSeries(ctx, TimeSeriesFilter{
			UserID:     caller.UserID,
			AppID:      strings.TrimSpace(req.AppId),
			GroupID:    groupID,
			MetricKey:  strings.TrimSpace(req.MetricKey),
			Bucket:     timeBucketToUnit(bucket),
			From:       timestampOrZero(req.From),
			To:         timestampOrZero(req.To),
			TagFilters: req.TagFilters,
		})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "query raw time series: %v", err)
		}
		points := make([]*pulsev1.TimeSeriesPoint, 0, len(buckets))
		for _, b := range buckets {
			points = append(points, &pulsev1.TimeSeriesPoint{
				BucketStart: timestamppb.New(b.BucketStart),
				Value:       b.Value,
				Count:       b.Count,
			})
		}
		return &pulsev1.QueryTimeSeriesResponse{
			MetricKey: req.MetricKey,
			Kind:      dbKindToProto(dbKind),
			Points:    points,
		}, nil
	}

	aggs, err := s.store.QueryDailyAggs(ctx, AggQueryFilter{
		UserID:     caller.UserID,
		AppID:      strings.TrimSpace(req.AppId),
		GroupID:    groupID,
		From:       timestampOrZero(req.From),
		To:         timestampOrZero(req.To),
		MetricKeys: []string{strings.TrimSpace(req.MetricKey)},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "query daily time series: %v", err)
	}
	kinds, _ := s.store.GetMetricKinds(ctx, caller.UserID, strings.TrimSpace(req.AppId))

	type bucketVal struct {
		val   float64
		count uint64
	}
	grouped := make(map[time.Time]*bucketVal)
	var dbKind string
	for _, a := range aggs {
		start := alignToBucket(a.Day.UTC(), bucket)
		bv, ok := grouped[start]
		if !ok {
			bv = &bucketVal{}
			grouped[start] = bv
		}
		bv.val += a.SumVal
		bv.count += uint64(a.CountVal)
		if dbKind == "" {
			if k, ok := kinds[a.AppID+"\x00"+a.MetricKey]; ok {
				dbKind = k
			}
		}
	}

	keys := make([]time.Time, 0, len(grouped))
	for t := range grouped {
		keys = append(keys, t)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Before(keys[j]) })

	points := make([]*pulsev1.TimeSeriesPoint, 0, len(keys))
	for _, t := range keys {
		bv := grouped[t]
		points = append(points, &pulsev1.TimeSeriesPoint{
			BucketStart: timestamppb.New(t),
			Value:       bv.val,
			Count:       bv.count,
		})
	}

	return &pulsev1.QueryTimeSeriesResponse{
		MetricKey: req.MetricKey,
		Kind:      dbKindToProto(dbKind),
		Points:    points,
	}, nil
}

// QueryAppBreakdown implements pulsev1.PulseQueryServiceServer.
func (s *Service) QueryAppBreakdown(ctx context.Context, req *pulsev1.QueryAppBreakdownRequest) (*pulsev1.QueryAppBreakdownResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		req = &pulsev1.QueryAppBreakdownRequest{}
	}
	groupID, err := parseOptionalUUID(req.GroupId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid group_id: %v", err)
	}

	apps, err := s.buildAppBreakdown(ctx, caller.UserID, groupID, timestampOrZero(req.From), timestampOrZero(req.To))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "query app breakdown: %v", err)
	}
	return &pulsev1.QueryAppBreakdownResponse{Apps: apps}, nil
}

// QueryWrapped implements pulsev1.PulseQueryServiceServer.
func (s *Service) QueryWrapped(ctx context.Context, req *pulsev1.QueryWrappedRequest) (*pulsev1.QueryWrappedResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || req.Year < 2000 || req.Year > 3000 {
		return nil, status.Error(codes.InvalidArgument, "valid year is required")
	}
	if req.Month < 0 || req.Month > 12 {
		return nil, status.Error(codes.InvalidArgument, "month must be 0 (full year) or 1..12")
	}
	groupID, err := parseOptionalUUID(req.GroupId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid group_id: %v", err)
	}

	var from, to time.Time
	if req.Month == 0 {
		from = time.Date(int(req.Year), time.January, 1, 0, 0, 0, 0, time.UTC)
		to = time.Date(int(req.Year), time.December, 31, 23, 59, 59, 0, time.UTC)
	} else {
		from = time.Date(int(req.Year), time.Month(req.Month), 1, 0, 0, 0, 0, time.UTC)
		to = from.AddDate(0, 1, 0).Add(-time.Second)
	}

	topApps, err := s.buildAppBreakdown(ctx, caller.UserID, groupID, from, to)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "query wrapped: %v", err)
	}

	highlights := make([]*pulsev1.WrappedHighlight, 0, len(topApps))
	for _, app := range topApps {
		if len(app.Metrics) == 0 {
			continue
		}
		topMetric := app.Metrics[0]
		for _, m := range app.Metrics[1:] {
			if m.Sum > topMetric.Sum {
				topMetric = m
			}
		}
		highlights = append(highlights, &pulsev1.WrappedHighlight{
			AppId:     app.AppId,
			Title:     fmt.Sprintf("Top activity in %s", app.AppId),
			Subtitle:  fmt.Sprintf("%d events recorded", app.TotalEvents),
			MetricKey: topMetric.MetricKey,
			Value:     topMetric.Sum,
			Label:     topMetric.TopLabel,
		})
	}

	return &pulsev1.QueryWrappedResponse{
		Year:       req.Year,
		Month:      req.Month,
		Highlights: highlights,
		TopApps:    topApps,
	}, nil
}

// GetStorageUsage implements pulsev1.PulseQueryServiceServer.
func (s *Service) GetStorageUsage(ctx context.Context, req *pulsev1.GetStorageUsageRequest) (*pulsev1.GetStorageUsageResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		req = &pulsev1.GetStorageUsageRequest{}
	}

	quotas, err := s.store.ListQuotas(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list quotas: %v", err)
	}

	resolveLimit := func(scopeType, scopeID string) int64 {
		if s.pruner != nil {
			return s.pruner.ResolveLimit(quotas, scopeType, scopeID)
		}
		switch scopeType {
		case ScopeGlobal:
			return 2048 * 1024 * 1024
		default:
			return 512 * 1024 * 1024
		}
	}

	globalUsed, err := s.store.GetGlobalUsageBytes(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get global usage: %v", err)
	}
	globalLimit := resolveLimit(ScopeGlobal, GlobalScopeID)

	appFilter := strings.TrimSpace(req.AppId)
	appUsages, err := s.store.ListAppUsageBytes(ctx, appFilter)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list app usage: %v", err)
	}
	perApp := make([]*pulsev1.StorageQuota, 0, len(appUsages))
	for _, au := range appUsages {
		lim := resolveLimit(ScopeApp, au.ScopeID)
		perApp = append(perApp, makeStorageQuotaProto(au.ScopeID, au.UsedBytes, lim))
	}

	userUsed, err := s.store.GetUserUsageBytes(ctx, caller.UserID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get user usage: %v", err)
	}
	userLimit := resolveLimit(ScopeUser, caller.UserID.String())

	return &pulsev1.GetStorageUsageResponse{
		Global:  makeStorageQuotaProto(GlobalScopeID, globalUsed, globalLimit),
		PerApp:  perApp,
		PerUser: makeStorageQuotaProto(caller.UserID.String(), userUsed, userLimit),
	}, nil
}

func (s *Service) buildAppBreakdown(ctx context.Context, userID uuid.UUID, groupID *uuid.UUID, from, to time.Time) ([]*pulsev1.AppUsageBreakdown, error) {
	aggs, err := s.store.QueryDailyAggs(ctx, AggQueryFilter{
		UserID:  userID,
		GroupID: groupID,
		From:    from,
		To:      to,
	})
	if err != nil {
		return nil, err
	}
	kinds, _ := s.store.GetMetricKinds(ctx, userID, "")

	combined := combineMetricAggregates(aggs, kinds)
	byApp := make(map[string]*pulsev1.AppUsageBreakdown)
	for _, m := range combined {
		b, ok := byApp[m.AppId]
		if !ok {
			b = &pulsev1.AppUsageBreakdown{AppId: m.AppId}
			byApp[m.AppId] = b
		}
		b.TotalEvents += m.Count
		if m.Kind == pulsev1.MetricKind_METRIC_KIND_DURATION_SEC || strings.Contains(strings.ToLower(m.MetricKey), "duration") {
			b.TotalDurationSec += m.Sum
		}
		b.Metrics = append(b.Metrics, m)
	}

	apps := make([]*pulsev1.AppUsageBreakdown, 0, len(byApp))
	for _, b := range byApp {
		apps = append(apps, b)
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].TotalEvents != apps[j].TotalEvents {
			return apps[i].TotalEvents > apps[j].TotalEvents
		}
		return apps[i].AppId < apps[j].AppId
	})
	return apps, nil
}

func combineMetricAggregates(aggs []DailyAggRecord, kinds map[string]string) []*pulsev1.MetricAggregate {
	type key struct {
		appID     string
		metricKey string
	}
	type acc struct {
		appID     string
		metricKey string
		sum       float64
		count     int64
		min       float64
		max       float64
		hasVal    bool
		labels    map[string]int64
	}
	m := make(map[key]*acc)
	for _, a := range aggs {
		k := key{appID: a.AppID, metricKey: a.MetricKey}
		entry, ok := m[k]
		if !ok {
			entry = &acc{
				appID:     a.AppID,
				metricKey: a.MetricKey,
				min:       a.MinVal,
				max:       a.MaxVal,
				hasVal:    true,
				labels:    make(map[string]int64),
			}
			m[k] = entry
		}
		entry.sum += a.SumVal
		entry.count += a.CountVal
		if a.MinVal < entry.min {
			entry.min = a.MinVal
		}
		if a.MaxVal > entry.max {
			entry.max = a.MaxVal
		}
		for lbl, cnt := range a.TopLabels {
			entry.labels[lbl] += cnt
		}
	}

	out := make([]*pulsev1.MetricAggregate, 0, len(m))
	for _, entry := range m {
		avg := 0.0
		if entry.count > 0 {
			avg = entry.sum / float64(entry.count)
		}
		dbKind := kinds[entry.appID+"\x00"+entry.metricKey]
		out = append(out, &pulsev1.MetricAggregate{
			AppId:     entry.appID,
			MetricKey: entry.metricKey,
			Kind:      dbKindToProto(dbKind),
			Sum:       entry.sum,
			Avg:       avg,
			Min:       entry.min,
			Max:       entry.max,
			Count:     uint64(entry.count),
			TopLabel:  pickTopLabel(entry.labels),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AppId != out[j].AppId {
			return out[i].AppId < out[j].AppId
		}
		return out[i].MetricKey < out[j].MetricKey
	})
	return out
}

func makeStorageQuotaProto(scopeID string, used, limit int64) *pulsev1.StorageQuota {
	ratio := 0.0
	if limit > 0 {
		ratio = float64(used) / float64(limit)
	}
	return &pulsev1.StorageQuota{
		ScopeId:    scopeID,
		UsedBytes:  used,
		LimitBytes: limit,
		UsageRatio: ratio,
	}
}

func estimatePayloadBytes(ev *pulsev1.PulseEvent) int {
	b, err := json.Marshal(struct {
		EventID   string            `json:"event_id"`
		AppID     string            `json:"app_id"`
		DeviceID  string            `json:"device_id,omitempty"`
		GroupID   string            `json:"group_id,omitempty"`
		MetricKey string            `json:"metric_key"`
		Kind      int32             `json:"kind"`
		NumValue  float64           `json:"num_value"`
		StrValue  string            `json:"str_value,omitempty"`
		Tags      map[string]string `json:"tags,omitempty"`
	}{
		EventID:   ev.EventId,
		AppID:     ev.AppId,
		DeviceID:  ev.DeviceId,
		GroupID:   ev.GroupId,
		MetricKey: ev.MetricKey,
		Kind:      int32(ev.Kind),
		NumValue:  ev.NumValue,
		StrValue:  ev.StrValue,
		Tags:      ev.Tags,
	})
	if err != nil {
		return len(ev.StrValue) + len(ev.MetricKey) + 128
	}
	return len(b)
}

func protoKindToDB(k pulsev1.MetricKind) string {
	switch k {
	case pulsev1.MetricKind_METRIC_KIND_DURATION_SEC:
		return "DURATION"
	case pulsev1.MetricKind_METRIC_KIND_RATIO:
		return "GAUGE"
	case pulsev1.MetricKind_METRIC_KIND_LABEL:
		return "LABEL"
	case pulsev1.MetricKind_METRIC_KIND_COUNT, pulsev1.MetricKind_METRIC_KIND_BYTES:
		return "COUNTER"
	default:
		return "COUNTER"
	}
}

func dbKindToProto(k string) pulsev1.MetricKind {
	switch strings.ToUpper(k) {
	case "DURATION":
		return pulsev1.MetricKind_METRIC_KIND_DURATION_SEC
	case "GAUGE":
		return pulsev1.MetricKind_METRIC_KIND_RATIO
	case "LABEL":
		return pulsev1.MetricKind_METRIC_KIND_LABEL
	case "COUNTER":
		return pulsev1.MetricKind_METRIC_KIND_COUNT
	default:
		return pulsev1.MetricKind_METRIC_KIND_UNSPECIFIED
	}
}

func timeBucketToUnit(b pulsev1.TimeBucket) string {
	switch b {
	case pulsev1.TimeBucket_TIME_BUCKET_HOUR:
		return "hour"
	case pulsev1.TimeBucket_TIME_BUCKET_WEEK:
		return "week"
	case pulsev1.TimeBucket_TIME_BUCKET_MONTH:
		return "month"
	default:
		return "day"
	}
}

func alignToBucket(t time.Time, b pulsev1.TimeBucket) time.Time {
	t = t.UTC()
	switch b {
	case pulsev1.TimeBucket_TIME_BUCKET_HOUR:
		return t.Truncate(time.Hour)
	case pulsev1.TimeBucket_TIME_BUCKET_WEEK:
		day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		offset := (int(day.Weekday()) + 6) % 7 // Monday = 0
		return day.AddDate(0, 0, -offset)
	case pulsev1.TimeBucket_TIME_BUCKET_MONTH:
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	default:
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
}

func parseOptionalUUID(raw string) (*uuid.UUID, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := uuid.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func timestampOrZero(ts *timestamppb.Timestamp) time.Time {
	if ts == nil || !ts.IsValid() {
		return time.Time{}
	}
	return ts.AsTime().UTC()
}

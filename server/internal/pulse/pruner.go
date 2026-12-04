package pulse

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// HighWatermarkRatio triggers pruning when raw pulse_events usage exceeds 90% of a quota.
	HighWatermarkRatio = 0.90
	// LowWatermarkRatio is the target ratio (75%) pruned down to once triggered.
	LowWatermarkRatio = 0.75
	// DefaultPruneInterval is the background pruning cadence.
	DefaultPruneInterval = 15 * time.Minute
)

// QuotaDefaults supplies fallback byte limits when no explicit pulse_quotas row exists.
type QuotaDefaults struct {
	GlobalBytes int64
	AppBytes    int64
	UserBytes   int64
}

// PruneAction records a single scope pruning operation performed by Pruner.
type PruneAction struct {
	ScopeType    string
	ScopeID      string
	LimitBytes   int64
	BeforeBytes  int64
	TargetBytes  int64
	DeletedRows  int64
	FreedBytes   int64
}

// PruneReport summarizes a full 3-level (USER -> APP -> GLOBAL) prune pass.
type PruneReport struct {
	Actions      []PruneAction
	TotalDeleted int64
	TotalFreed   int64
}

// Pruner enforces simultaneous 3-level Pulse storage quotas (USER -> APP -> GLOBAL).
type Pruner struct {
	store    Store
	defaults QuotaDefaults
	interval time.Duration

	mu sync.Mutex
}

// NewPruner constructs a 3-level Quota Pruner.
func NewPruner(store Store, defaults QuotaDefaults, interval time.Duration) *Pruner {
	if defaults.GlobalBytes <= 0 {
		defaults.GlobalBytes = 2048 * 1024 * 1024
	}
	if defaults.AppBytes <= 0 {
		defaults.AppBytes = 512 * 1024 * 1024
	}
	if defaults.UserBytes <= 0 {
		defaults.UserBytes = 512 * 1024 * 1024
	}
	if interval <= 0 {
		interval = DefaultPruneInterval
	}
	return &Pruner{
		store:    store,
		defaults: defaults,
		interval: interval,
	}
}

// Start runs the background pruning loop every interval until ctx is cancelled.
func (p *Pruner) Start(ctx context.Context) {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = p.PruneNow(ctx)
		}
	}
}

// GetQuotas returns all live quota overrides stored in pulse_quotas.
func (p *Pruner) GetQuotas(ctx context.Context) ([]QuotaConfig, error) {
	return p.store.ListQuotas(ctx)
}

// SetQuota creates or updates a live quota limit without restarting the server.
func (p *Pruner) SetQuota(ctx context.Context, scopeType, scopeID string, maxBytes int64) error {
	scopeType = strings.ToUpper(strings.TrimSpace(scopeType))
	scopeID = strings.TrimSpace(scopeID)
	switch scopeType {
	case ScopeGlobal, ScopeApp, ScopeUser:
	default:
		return fmt.Errorf("pulse: invalid quota scope_type %q (must be GLOBAL, APP, or USER)", scopeType)
	}
	if scopeID == "" {
		if scopeType == ScopeGlobal {
			scopeID = GlobalScopeID
		} else {
			return fmt.Errorf("pulse: scope_id must not be empty for %s quota", scopeType)
		}
	}
	if maxBytes <= 0 {
		return fmt.Errorf("pulse: max_bytes must be > 0")
	}
	return p.store.UpsertQuota(ctx, scopeType, scopeID, maxBytes)
}

// ResolveLimit resolves the effective byte limit for (scopeType, scopeID) from live
// pulse_quotas overrides, falling back to wildcard ("*") and then configured defaults.
func (p *Pruner) ResolveLimit(quotas []QuotaConfig, scopeType, scopeID string) int64 {
	var exact int64
	var wildcard int64
	for _, q := range quotas {
		if q.ScopeType != scopeType {
			continue
		}
		if q.ScopeID == scopeID {
			exact = q.MaxBytes
			break
		}
		if q.ScopeID == WildcardScopeID || (scopeType == ScopeGlobal && q.ScopeID == GlobalScopeID) {
			wildcard = q.MaxBytes
		}
	}
	if exact > 0 {
		return exact
	}
	if wildcard > 0 {
		return wildcard
	}
	switch scopeType {
	case ScopeGlobal:
		return p.defaults.GlobalBytes
	case ScopeApp:
		return p.defaults.AppBytes
	case ScopeUser:
		return p.defaults.UserBytes
	default:
		return p.defaults.GlobalBytes
	}
}

// PruneNow executes a full 3-level quota check in strict order: USER -> APP -> GLOBAL.
// Whenever usage exceeds 90% of a limit, oldest raw events are ensured in pulse_daily_agg
// and deleted (ORDER BY occurred_at ASC) until usage drops strictly below 75% of that limit.
func (p *Pruner) PruneNow(ctx context.Context) (PruneReport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var report PruneReport
	quotas, err := p.store.ListQuotas(ctx)
	if err != nil {
		return report, fmt.Errorf("pulse: load quotas: %w", err)
	}

	// Level 1: USER limits
	userUsages, err := p.store.ListUserUsageBytes(ctx)
	if err != nil {
		return report, fmt.Errorf("pulse: list user usage: %w", err)
	}
	for _, u := range userUsages {
		limit := p.ResolveLimit(quotas, ScopeUser, u.ScopeID)
		if action, pruned, err := p.maybePruneScope(ctx, ScopeUser, u.ScopeID, u.UsedBytes, limit); err != nil {
			return report, err
		} else if pruned {
			report.Actions = append(report.Actions, action)
			report.TotalDeleted += action.DeletedRows
			report.TotalFreed += action.FreedBytes
		}
	}

	// Level 2: APP limits (re-read usage after user pruning)
	appUsages, err := p.store.ListAppUsageBytes(ctx, "")
	if err != nil {
		return report, fmt.Errorf("pulse: list app usage: %w", err)
	}
	for _, a := range appUsages {
		limit := p.ResolveLimit(quotas, ScopeApp, a.ScopeID)
		if action, pruned, err := p.maybePruneScope(ctx, ScopeApp, a.ScopeID, a.UsedBytes, limit); err != nil {
			return report, err
		} else if pruned {
			report.Actions = append(report.Actions, action)
			report.TotalDeleted += action.DeletedRows
			report.TotalFreed += action.FreedBytes
		}
	}

	// Level 3: GLOBAL limit (re-read usage after user & app pruning)
	globalUsed, err := p.store.GetGlobalUsageBytes(ctx)
	if err != nil {
		return report, fmt.Errorf("pulse: get global usage: %w", err)
	}
	globalLimit := p.ResolveLimit(quotas, ScopeGlobal, GlobalScopeID)
	if action, pruned, err := p.maybePruneScope(ctx, ScopeGlobal, GlobalScopeID, globalUsed, globalLimit); err != nil {
		return report, err
	} else if pruned {
		report.Actions = append(report.Actions, action)
		report.TotalDeleted += action.DeletedRows
		report.TotalFreed += action.FreedBytes
	}

	return report, nil
}

func (p *Pruner) maybePruneScope(ctx context.Context, scopeType, scopeID string, usedBytes, limitBytes int64) (PruneAction, bool, error) {
	if limitBytes <= 0 {
		return PruneAction{}, false, nil
	}
	highThreshold := int64(float64(limitBytes) * HighWatermarkRatio)
	if usedBytes <= highThreshold {
		return PruneAction{}, false, nil
	}
	targetBytes := int64(float64(limitBytes) * LowWatermarkRatio)
	deleted, freed, err := p.store.PruneScope(ctx, scopeType, scopeID, targetBytes)
	if err != nil {
		return PruneAction{}, false, err
	}
	return PruneAction{
		ScopeType:   scopeType,
		ScopeID:     scopeID,
		LimitBytes:  limitBytes,
		BeforeBytes: usedBytes,
		TargetBytes: targetBytes,
		DeletedRows: deleted,
		FreedBytes:  freed,
	}, true, nil
}

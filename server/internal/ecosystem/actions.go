package ecosystem

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ActionService implements ecosystemv1.ActionServiceServer.
type ActionService struct {
	ecosystemv1.UnimplementedActionServiceServer

	store         ActionStore
	notify        *NotifyService
	dispatcher    ActionDispatcher
	extractCaller CallerExtractor
}

// ActionOption configures ActionService.
type ActionOption func(*ActionService)

// WithActionCallerExtractor overrides how caller identity is extracted from context.
func WithActionCallerExtractor(fn CallerExtractor) ActionOption {
	return func(s *ActionService) {
		if fn != nil {
			s.extractCaller = fn
		}
	}
}

// WithActionNotifyService connects ActionService to NotifyService so matched automation
// rules can push interactive action notifications to the user.
func WithActionNotifyService(n *NotifyService) ActionOption {
	return func(s *ActionService) {
		s.notify = n
	}
}

// WithActionDispatcher attaches a direct action execution dispatcher for matched rules.
func WithActionDispatcher(fn ActionDispatcher) ActionOption {
	return func(s *ActionService) {
		s.dispatcher = fn
	}
}

// NewActionService constructs an ActionServiceServer.
func NewActionService(store ActionStore, opts ...ActionOption) *ActionService {
	s := &ActionService{
		store:         store,
		extractCaller: defaultCallerExtractor,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// EmitEvent implements ecosystemv1.ActionServiceServer.
func (s *ActionService) EmitEvent(ctx context.Context, req *ecosystemv1.EmitEventRequest) (*ecosystemv1.EmitEventResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	appID := strings.TrimSpace(req.AppId)
	if appID == "" {
		appID = caller.AppID
	}
	if appID == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}
	eventType := strings.TrimSpace(req.EventType)
	if eventType == "" {
		return nil, status.Error(codes.InvalidArgument, "event_type is required")
	}

	userID := caller.UserID
	if rawUID := strings.TrimSpace(req.UserId); rawUID != "" {
		parsed, err := uuid.Parse(rawUID)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid user_id: %v", err)
		}
		userID = parsed
	}

	rules, err := s.store.ListEnabledRulesForEvent(ctx, userID, appID, eventType)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "query automation rules: %v", err)
	}

	var payloadMap map[string]any
	if strings.TrimSpace(req.PayloadJson) != "" {
		_ = json.Unmarshal([]byte(req.PayloadJson), &payloadMap)
	}

	eventID := db.NewUUIDv7().String()
	var matched uint32

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if !matchesFilterExpr(rule.FilterExpr, payloadMap) {
			continue
		}
		matched++

		actionPayload := req.PayloadJson
		if strings.TrimSpace(rule.PayloadTemplateJSON) != "" {
			actionPayload = renderPayloadTemplate(rule.PayloadTemplateJSON, payloadMap)
		}

		if s.dispatcher != nil {
			if err := s.dispatcher(ctx, ActionDispatch{
				UserID:      userID,
				SourceAppID: appID,
				TargetAppID: rule.TargetAppID,
				ActionID:    rule.ActionID,
				PayloadJSON: actionPayload,
			}); err != nil {
				return nil, status.Errorf(codes.Internal, "dispatch rule %s: %v", rule.ID, err)
			}
		}

		if s.notify != nil {
			ruleLabel := rule.Name
			if ruleLabel == "" {
				ruleLabel = fmt.Sprintf("Run %s", rule.ActionID)
			}
			notifyCtx := WithCaller(ctx, Caller{
				UserID: userID,
				AppID:  appID,
				Tier:   TierEcosystem,
			})
			_, _ = s.notify.PushNotification(notifyCtx, &ecosystemv1.PushNotificationRequest{
				UserId:   userID.String(),
				AppId:    appID,
				Title:    fmt.Sprintf("Automation: %s", ruleLabel),
				Body:     fmt.Sprintf("%s triggered %s on %s", eventType, rule.ActionID, rule.TargetAppID),
				Priority: ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_NORMAL,
				ActionButtons: []*ecosystemv1.NotificationActionButton{
					{
						Id:          "run-" + rule.ID.String(),
						Label:       ruleLabel,
						TargetAppId: rule.TargetAppID,
						ActionId:    rule.ActionID,
						PayloadJson: actionPayload,
					},
				},
			})
		}
	}

	return &ecosystemv1.EmitEventResponse{
		EventId:      eventID,
		MatchedRules: matched,
	}, nil
}

// ListMyRules implements ecosystemv1.ActionServiceServer.
func (s *ActionService) ListMyRules(ctx context.Context, req *ecosystemv1.ListMyRulesRequest) (*ecosystemv1.ListMyRulesResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		req = &ecosystemv1.ListMyRulesRequest{}
	}

	rules, err := s.store.ListUserRules(ctx, caller.UserID, strings.TrimSpace(req.SourceAppId))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list rules: %v", err)
	}

	out := make([]*ecosystemv1.AutomationRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ruleToProto(r))
	}
	return &ecosystemv1.ListMyRulesResponse{Rules: out}, nil
}

// UpsertRule implements ecosystemv1.ActionServiceServer.
func (s *ActionService) UpsertRule(ctx context.Context, req *ecosystemv1.UpsertRuleRequest) (*ecosystemv1.UpsertRuleResponse, error) {
	caller, err := requireEcosystem(s.extractCaller, ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || req.Rule == nil {
		return nil, status.Error(codes.InvalidArgument, "rule is required")
	}

	r := req.Rule
	if strings.TrimSpace(r.SourceAppId) == "" || strings.TrimSpace(r.EventType) == "" ||
		strings.TrimSpace(r.TargetAppId) == "" || strings.TrimSpace(r.ActionId) == "" {
		return nil, status.Error(codes.InvalidArgument, "source_app_id, event_type, target_app_id, and action_id are required")
	}

	ruleID := db.NewUUIDv7()
	if rawID := strings.TrimSpace(r.RuleId); rawID != "" {
		parsed, err := uuid.Parse(rawID)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid rule_id: %v", err)
		}
		ruleID = parsed
	}

	saved, err := s.store.UpsertRule(ctx, AutomationRuleRecord{
		ID:                  ruleID,
		UserID:              caller.UserID,
		Name:                strings.TrimSpace(r.Name),
		SourceAppID:         strings.TrimSpace(r.SourceAppId),
		EventType:           strings.TrimSpace(r.EventType),
		FilterExpr:          strings.TrimSpace(r.FilterExpr),
		TargetAppID:         strings.TrimSpace(r.TargetAppId),
		ActionID:            strings.TrimSpace(r.ActionId),
		PayloadTemplateJSON: strings.TrimSpace(r.PayloadTemplateJson),
		Enabled:             r.Enabled,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "upsert rule: %v", err)
	}

	return &ecosystemv1.UpsertRuleResponse{
		Rule: ruleToProto(saved),
	}, nil
}

// ResolveFileHandler implements ecosystemv1.ActionServiceServer.
// Matches file extension, MIME type (exact or wildcard), and URI scheme against
// registered AppManifest file_handlers.
func (s *ActionService) ResolveFileHandler(ctx context.Context, req *ecosystemv1.ResolveFileHandlerRequest) (*ecosystemv1.ResolveFileHandlerResponse, error) {
	if _, err := requireEcosystem(s.extractCaller, ctx); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	filename := strings.TrimSpace(req.Filename)
	mimeType := strings.ToLower(strings.TrimSpace(req.MimeType))
	if filename == "" && mimeType == "" {
		return nil, status.Error(codes.InvalidArgument, "filename or mime_type is required")
	}

	uriScheme := extractURIScheme(filename)
	ext := normalizeExt(filepath.Ext(stripQueryAndFragment(filename)))

	manifests, err := s.store.ListAppManifests(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list app manifests: %v", err)
	}

	var handlers []*ecosystemv1.ResolvedFileHandler
	for _, m := range manifests {
		// 1. Direct URI scheme match on manifest.uri_scheme
		if uriScheme != "" && m.URIScheme != "" && strings.EqualFold(strings.TrimSuffix(m.URIScheme, "://"), uriScheme) {
			actionID := "open_uri"
			label := "Open in " + m.Name
			if len(m.FileHandlers) > 0 && m.FileHandlers[0].ActionID != "" {
				actionID = m.FileHandlers[0].ActionID
				if m.FileHandlers[0].Label != "" {
					label = m.FileHandlers[0].Label
				}
			}
			handlers = append(handlers, &ecosystemv1.ResolvedFileHandler{
				AppId:          m.AppID,
				AppName:        m.Name,
				AndroidPackage: m.AndroidPackage,
				UriScheme:      m.URIScheme,
				ActionId:       actionID,
				Label:          label,
				Priority:       100,
			})
			continue
		}

		// 2. FileHandler extension & MIME type matching
		for _, fh := range m.FileHandlers {
			var score int32
			extMatched := false
			if ext != "" {
				for _, e := range fh.Extensions {
					if normalizeExt(e) == ext {
						extMatched = true
						break
					}
				}
			}

			mimeScore := int32(0)
			if mimeType != "" {
				for _, mt := range fh.MimeTypes {
					mt = strings.ToLower(strings.TrimSpace(mt))
					if mt == "" {
						continue
					}
					if mt == mimeType {
						if mimeScore < 80 {
							mimeScore = 80
						}
					} else if strings.HasSuffix(mt, "/*") {
						prefix := strings.TrimSuffix(mt, "*")
						if strings.HasPrefix(mimeType, prefix) && mimeScore < 60 {
							mimeScore = 60
						}
					} else if mt == "*/*" && mimeScore < 20 {
						mimeScore = 20
					}
				}
			}

			if extMatched && mimeScore > 0 {
				score = mimeScore + 10 // exact mime + ext = 90
			} else if mimeScore > 0 {
				score = mimeScore
			} else if extMatched {
				score = 50
			}

			if score > 0 {
				label := fh.Label
				if label == "" {
					label = "Open in " + m.Name
				}
				handlers = append(handlers, &ecosystemv1.ResolvedFileHandler{
					AppId:          m.AppID,
					AppName:        m.Name,
					AndroidPackage: m.AndroidPackage,
					UriScheme:      m.URIScheme,
					ActionId:       fh.ActionID,
					Label:          label,
					Priority:       score,
				})
			}
		}
	}

	sort.Slice(handlers, func(i, j int) bool {
		if handlers[i].Priority != handlers[j].Priority {
			return handlers[i].Priority > handlers[j].Priority
		}
		if handlers[i].AppId != handlers[j].AppId {
			return handlers[i].AppId < handlers[j].AppId
		}
		return handlers[i].ActionId < handlers[j].ActionId
	})

	return &ecosystemv1.ResolveFileHandlerResponse{Handlers: handlers}, nil
}

func ruleToProto(r AutomationRuleRecord) *ecosystemv1.AutomationRule {
	return &ecosystemv1.AutomationRule{
		RuleId:              r.ID.String(),
		Name:                r.Name,
		Enabled:             r.Enabled,
		SourceAppId:         r.SourceAppID,
		EventType:           r.EventType,
		FilterExpr:          r.FilterExpr,
		TargetAppId:         r.TargetAppID,
		ActionId:            r.ActionID,
		PayloadTemplateJson: r.PayloadTemplateJSON,
		UpdatedAt:           timestamppb.New(r.CreatedAt.UTC()),
	}
}

// matchesFilterExpr evaluates simple "key=value" (or comma-separated "k1=v1,k2=v2") filter expressions.
func matchesFilterExpr(expr string, payload map[string]any) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	if len(payload) == 0 {
		return false
	}
	parts := strings.Split(expr, ",")
	for _, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		want := strings.TrimSpace(kv[1])
		val, ok := payload[k]
		if !ok {
			return false
		}
		if fmt.Sprint(val) != want {
			return false
		}
	}
	return true
}

// renderPayloadTemplate substitutes {{key}} placeholders from payload values.
func renderPayloadTemplate(tmpl string, payload map[string]any) string {
	out := tmpl
	for k, v := range payload {
		out = strings.ReplaceAll(out, "{{"+k+"}}", fmt.Sprint(v))
	}
	return out
}

func extractURIScheme(s string) string {
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return ""
	}
	scheme := s[:idx]
	for _, r := range scheme {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.' {
			continue
		}
		return ""
	}
	return strings.ToLower(scheme)
}

func stripQueryAndFragment(s string) string {
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func normalizeExt(ext string) string {
	ext = strings.ToLower(strings.TrimSpace(ext))
	ext = strings.TrimPrefix(ext, ".")
	return ext
}

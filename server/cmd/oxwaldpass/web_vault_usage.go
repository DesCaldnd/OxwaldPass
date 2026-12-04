package main

import (
	"context"

	"github.com/google/uuid"

	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
)

func (a *webAdapter) VaultUsage(ctx context.Context, userID string) (web.VaultUsage, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return web.VaultUsage{}, web.ErrUnauthorized
	}
	const query = `
SELECT v.app_id, COALESCE(NULLIF(a.manifest_json->>'name', ''), v.app_id),
       SUM(v.size_bytes), COUNT(*), MAX(v.updated_at)
FROM vault_blobs v
JOIN apps a ON a.app_id = v.app_id
WHERE v.user_id = $1
GROUP BY v.app_id, a.manifest_json->>'name'
ORDER BY v.app_id`
	rows, err := a.pool.Query(ctx, query, uid)
	if err != nil {
		return web.VaultUsage{}, err
	}
	defer rows.Close()

	usage := web.VaultUsage{
		QuotaBytes: a.cfg.VaultDefaultUserBytes(),
		Apps:       []web.VaultAppUsage{},
	}
	for rows.Next() {
		var app web.VaultAppUsage
		if err := rows.Scan(&app.AppID, &app.Name, &app.UsedBytes, &app.BlobCount, &app.UpdatedAt); err != nil {
			return web.VaultUsage{}, err
		}
		usage.Apps = append(usage.Apps, app)
		usage.UsedBytes += app.UsedBytes
	}
	return usage, rows.Err()
}

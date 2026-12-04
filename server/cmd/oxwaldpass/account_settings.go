package main

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (a *webAdapter) verifiedPasswordHash(ctx context.Context, userID, password string) (string, error) {
	if password == "" {
		return "", web.ErrInvalidInput
	}
	var hash string
	err := a.pool.QueryRow(ctx, `
		SELECT password_hash FROM users WHERE id = $1 AND disabled_at IS NULL
	`, userID).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", web.ErrUnauthorized
	}
	if err != nil {
		return "", err
	}
	if ok, err := auth.VerifyPassword(password, hash); err != nil || !ok {
		return "", web.ErrInvalidPassword
	}
	return hash, nil
}

func (a *webAdapter) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if utf8.RuneCountInString(newPassword) < 8 || len(newPassword) > 1024 || newPassword == currentPassword {
		return web.ErrInvalidInput
	}
	currentHash, err := a.verifiedPasswordHash(ctx, userID, currentPassword)
	if err != nil {
		return err
	}
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	tag, err := a.pool.Exec(ctx, `
		UPDATE users SET password_hash = $3
		WHERE id = $1 AND password_hash = $2 AND disabled_at IS NULL
	`, userID, currentHash, newHash)
	if err == nil && tag.RowsAffected() == 0 {
		return web.ErrConflict
	}
	return err
}

func (a *webAdapter) ChangeEmail(ctx context.Context, userID, currentPassword, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || !strings.Contains(email, "@") || len(email) > 254 {
		return web.ErrInvalidInput
	}
	currentHash, err := a.verifiedPasswordHash(ctx, userID, currentPassword)
	if err != nil {
		return err
	}
	tag, err := a.pool.Exec(ctx, `
		UPDATE users AS u
		SET email = $3, email_verified_at = CASE WHEN u.email = $3 THEN u.email_verified_at END
		WHERE u.id = $1 AND u.password_hash = $2 AND u.disabled_at IS NULL
		  AND NOT EXISTS (SELECT 1 FROM users other WHERE other.id <> u.id AND other.username = $3)
	`, userID, currentHash, email)
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && dbErr.Code == "23505" || err == nil && tag.RowsAffected() == 0 {
		return web.ErrConflict
	}
	return err
}

func (a *webAdapter) BindSessionDevice(ctx context.Context, userID, sessionID, deviceID string) error {
	device, err := uuid.Parse(deviceID)
	if err != nil || device == uuid.Nil {
		return web.ErrInvalidInput
	}
	tag, err := a.pool.Exec(ctx, `
		UPDATE sessions AS s SET device_id = $3
		WHERE s.id = $1 AND s.user_id = $2 AND s.app_id = $4
		  AND s.revoked_at IS NULL AND s.sliding_expires_at > NOW()
		  AND (s.device_id IS NULL OR s.device_id = $3)
		  AND EXISTS (
		    SELECT 1 FROM devices d
		    WHERE d.id = $3 AND d.user_id = s.user_id AND d.revoked_at IS NULL
		  )
	`, sessionID, userID, device, builtinPassAppID)
	if err == nil && tag.RowsAffected() == 0 {
		return web.ErrForbidden
	}
	return err
}

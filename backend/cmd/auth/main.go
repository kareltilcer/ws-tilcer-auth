// auth is the entrypoint: load config, open + migrate the SQLite database, seed the
// bootstrap superuser when the DB is empty, then start the HTTP server. Handlers
// land in later phases; the router exposes the full URL surface from day one and
// returns 501 for handlers still pending so the gap is visible in dev.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/mfachallenge"
	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/auth/session"
	"github.com/tilcer/auth/backend/internal/config"
	"github.com/tilcer/auth/backend/internal/db"
	httpx "github.com/tilcer/auth/backend/internal/http"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	authlog "github.com/tilcer/auth/backend/internal/log"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/users"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	logger := authlog.New()

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	logger.Info("config loaded", slog.String("cfg", cfg.String()))
	authmw.ConfigureTrust(cfg.TrustForwardedFor)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	database, err := db.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer database.Close()

	if err := db.Migrate(ctx, database); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	logger.Info("migrations applied")

	hasher := password.New(password.Params{
		MemoryKiB: cfg.ArgonMemoryKiB,
		Time:      cfg.ArgonTime,
		Threads:   cfg.ArgonThreads,
	})

	if err := users.EnsureBootstrapSuperuser(ctx, database, hasher, users.BootstrapConfig{
		Email:    cfg.BootstrapEmail,
		Password: cfg.BootstrapPassword,
	}); err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	if cfg.DevSeed {
		if err := users.DevSeed(ctx, database, hasher); err != nil {
			return fmt.Errorf("dev seed: %w", err)
		}
		logger.Info("dev seed applied")
	}

	jwtSigner := authjwt.New(cfg.JWTSecret, cfg.BaseURL, time.Duration(cfg.JWTAccessTTLSec)*time.Second)
	sessions := session.New(database, time.Duration(cfg.SessionTTLDays)*24*time.Hour)
	mfaStore := mfachallenge.New(database, 5*time.Minute)
	mailer, err := mail.FromConfig(cfg, logger)
	if err != nil {
		return fmt.Errorf("mail: %w", err)
	}

	router := httpx.NewRouter(&httpx.Deps{
		Cfg:       cfg,
		DB:        database,
		Logger:    logger,
		Hasher:    hasher,
		JWTSigner: jwtSigner,
		Sessions:  sessions,
		MFA:       mfaStore,
		Mailer:    mailer,
	})

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errc := make(chan error, 1)
	go func() {
		logger.Info("http listening", slog.String("addr", cfg.Addr))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errc:
		return fmt.Errorf("http server: %w", err)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	logger.Info("shutdown complete")
	return nil
}

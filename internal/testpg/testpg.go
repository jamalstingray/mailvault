// Package testpg boots a throwaway PostgreSQL container with the MailVault
// schema applied, for integration tests that need a real database.
//
// It lives outside _test.go files so several packages can share it. Nothing in
// the production binaries imports it, so dockertest stays out of their build.
package testpg

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	"github.com/ory/dockertest/v3"
	"github.com/stretchr/testify/require"
)

// Start returns a migrated database as a pgxpool, plus its DSN. The container
// is purged when the test, or the benchmark, finishes.
func Start(t testing.TB) (*pgxpool.Pool, string) {
	t.Helper()

	docker, err := dockertest.NewPool("")
	require.NoError(t, err)
	require.NoError(t, docker.Client.Ping())

	res, err := docker.Run("postgres", "16-alpine", []string{
		"POSTGRES_PASSWORD=secret",
		"POSTGRES_DB=mailvault_test",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = docker.Purge(res) })

	dsn := fmt.Sprintf(
		"postgres://postgres:secret@localhost:%s/mailvault_test?sslmode=disable",
		res.GetPort("5432/tcp"),
	)

	require.NoError(t, docker.Retry(func() error {
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		return db.Ping()
	}))

	// MigrateUp requires a dedicated, short-lived *sql.DB the caller closes;
	// see its doc comment for why.
	migrateDB, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	require.NoError(t, pg.MigrateUp(migrateDB))
	require.NoError(t, migrateDB.Close())

	pool, err := pgxpool.New(context.Background(), dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	return pool, dsn
}

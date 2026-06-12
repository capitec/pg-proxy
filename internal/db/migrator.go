package db

import (
	"database/sql"
	"embed"
	"fmt"
	"log/slog"
	"os"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrator handles database migrations
type Migrator struct {
	db      *sql.DB
	migrate *migrate.Migrate
	dbName  string
}

// NewMigrator creates a new migrator for the given database connection
func NewMigrator(db *sql.DB, dbName string) (*Migrator, error) {
	// Create source driver from embedded files
	source, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("failed to create migration source: %w", err)
	}

	// Create database driver
	driver, err := postgres.WithInstance(db, &postgres.Config{
		DatabaseName: dbName,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create postgres driver: %w", err)
	}

	// Create migrator
	m, err := migrate.NewWithInstance("iofs", source, dbName, driver)
	if err != nil {
		return nil, fmt.Errorf("failed to create migrator: %w", err)
	}

	return &Migrator{
		db:      db,
		migrate: m,
		dbName:  dbName,
	}, nil
}

// Up runs all pending migrations
func (m *Migrator) Up() error {
	slog.Debug("running database migrations")

	err := m.migrate.Up()
	if err != nil && err != migrate.ErrNoChange {
		return fmt.Errorf("migration failed: %w", err)
	}

	if err == migrate.ErrNoChange {
		slog.Debug("no new migrations to apply")
	} else {
		slog.Info("migrations applied successfully")
	}

	return nil
}

// Down rolls back the last migration
func (m *Migrator) Down() error {
	return m.migrate.Steps(-1)
}

// Reset rolls back all migrations and re-applies them
func (m *Migrator) Reset() error {
	if err := m.migrate.Down(); err != nil && err != migrate.ErrNoChange {
		return fmt.Errorf("rollback failed: %w", err)
	}
	return m.Up()
}

// Version returns the current migration version
func (m *Migrator) Version() (uint, bool, error) {
	return m.migrate.Version()
}

// Close closes the migrator
func (m *Migrator) Close() error {
	sourceErr, dbErr := m.migrate.Close()
	if sourceErr != nil {
		return sourceErr
	}
	return dbErr
}

// MustMigrate runs migrations and panics on error
func MustMigrate(db *sql.DB, dbName string) {
	migrator, err := NewMigrator(db, dbName)
	if err != nil {
		slog.Error("failed to create migrator", "error", err)
		os.Exit(1)
	}
	defer func() { _ = migrator.Close() }()

	if err := migrator.Up(); err != nil {
		slog.Error("failed to run migrations", "error", err)
		os.Exit(1)
	}

	version, dirty, err := migrator.Version()
	if err != nil && err != migrate.ErrNilVersion {
		slog.Warn("could not get migration version", "error", err)
	} else if err == nil {
		slog.Debug("database migration version", "version", version, "dirty", dirty)
	}
}

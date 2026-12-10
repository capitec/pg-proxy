package reporter

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"pgproxy/internal/config"

	"github.com/google/uuid"
)

// quoteIdentifier quotes a SQL identifier to prevent SQL injection.
// This is defense-in-depth - table names should already be validated.
func quoteIdentifier(name string) string {
	// Double any existing double quotes and wrap in double quotes
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// PostgresReporter logs query issues to a PostgreSQL database
type PostgresReporter struct {
	db        *sql.DB
	tableName string
}

// PostgresConfig holds configuration for PostgreSQL reporter
type PostgresConfig struct {
	DB          *sql.DB
	TableName   string // defaults to "query_issues"
	AutoMigrate bool   // if true, runs migrations automatically
}

// NewPostgresReporter creates a new PostgreSQL-backed reporter
func NewPostgresReporter(ctx context.Context, cfg PostgresConfig) (*PostgresReporter, error) {
	tableName := cfg.TableName
	if tableName == "" {
		tableName = "query_issues"
	}

	// Defense-in-depth: validate table name to prevent SQL injection
	// This should already be validated in config.LoadFromEnv(), but we check again
	// in case NewPostgresReporter is called directly with untrusted input
	if !config.IsValidIdentifier(tableName) {
		return nil, fmt.Errorf("invalid table name: %q (must be a valid SQL identifier)", tableName)
	}

	pr := &PostgresReporter{
		db:        cfg.DB,
		tableName: tableName,
	}

	// Only ensure table exists if not using migrations
	// When using migrations, call db.MustMigrate() separately
	if !cfg.AutoMigrate {
		if err := pr.ensureTable(ctx); err != nil {
			return nil, fmt.Errorf("failed to create table: %w", err)
		}
	}

	return pr, nil
}

func (pr *PostgresReporter) ensureTable(ctx context.Context) error {
	// Use quoted identifiers for defense-in-depth against SQL injection
	quotedTable := quoteIdentifier(pr.tableName)

	query := fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id UUID PRIMARY KEY,
			timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			query TEXT NOT NULL,
			fingerprint VARCHAR(64) NOT NULL,
			reason TEXT NOT NULL,
			details TEXT,
			suggested_fix TEXT,
			severity VARCHAR(20) NOT NULL,
			client_ip VARCHAR(45),
			database_name VARCHAR(255),
			username VARCHAR(255),
			was_blocked BOOLEAN NOT NULL DEFAULT FALSE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);

		CREATE INDEX IF NOT EXISTS %s ON %s(fingerprint);
		CREATE INDEX IF NOT EXISTS %s ON %s(timestamp DESC);
		CREATE INDEX IF NOT EXISTS %s ON %s(severity);
		CREATE INDEX IF NOT EXISTS %s ON %s(was_blocked);
	`, quotedTable,
		quoteIdentifier("idx_"+pr.tableName+"_fingerprint"), quotedTable,
		quoteIdentifier("idx_"+pr.tableName+"_timestamp"), quotedTable,
		quoteIdentifier("idx_"+pr.tableName+"_severity"), quotedTable,
		quoteIdentifier("idx_"+pr.tableName+"_was_blocked"), quotedTable)

	_, err := pr.db.ExecContext(ctx, query)
	return err
}

// Report logs a query issue to PostgreSQL
func (pr *PostgresReporter) Report(ctx context.Context, issue *QueryIssue) error {
	if issue.ID == "" {
		issue.ID = uuid.New().String()
	}
	if issue.Timestamp.IsZero() {
		issue.Timestamp = time.Now()
	}

	//nolint:gosec // G201: only the configured table name is formatted in, through quoteIdentifier; values are bound
	query := fmt.Sprintf(`
		INSERT INTO %s (id, timestamp, query, fingerprint, reason, details, suggested_fix, severity, client_ip, database_name, username, approved, was_blocked, cache_hit, routed_to)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`, quoteIdentifier(pr.tableName))

	// Convert empty RoutedTo to nil for database
	var routedTo *string
	if issue.RoutedTo != RoutedToNone {
		s := string(issue.RoutedTo)
		routedTo = &s
	}

	_, err := pr.db.ExecContext(ctx, query,
		issue.ID,
		issue.Timestamp,
		issue.Query,
		issue.Fingerprint,
		issue.Reason,
		issue.Details,
		issue.SuggestedFix,
		issue.Severity,
		issue.ClientIP,
		issue.Database,
		issue.Username,
		issue.Approved,
		issue.WasBlocked,
		issue.CacheHit,
		routedTo,
	)
	return err
}

// GetIssues retrieves recent issues
func (pr *PostgresReporter) GetIssues(ctx context.Context, limit int) ([]*QueryIssue, error) {
	query := fmt.Sprintf(`
		SELECT id, timestamp, query, fingerprint, reason, details, suggested_fix, severity, client_ip, database_name, username, approved, was_blocked, routed_to
		FROM %s
		ORDER BY timestamp DESC
		LIMIT $1
	`, quoteIdentifier(pr.tableName))

	return pr.scanIssues(ctx, query, limit)
}

// GetIssuesByFingerprint gets issues for a specific query pattern
func (pr *PostgresReporter) GetIssuesByFingerprint(ctx context.Context, fingerprint string, limit int) ([]*QueryIssue, error) {
	//nolint:gosec // G201: only the configured table name is formatted in, through quoteIdentifier; values are bound
	query := fmt.Sprintf(`
		SELECT id, timestamp, query, fingerprint, reason, details, suggested_fix, severity, client_ip, database_name, username, approved, was_blocked, routed_to
		FROM %s
		WHERE fingerprint = $1
		ORDER BY timestamp DESC
		LIMIT $2
	`, quoteIdentifier(pr.tableName))

	rows, err := pr.db.QueryContext(ctx, query, fingerprint, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return pr.scanRows(rows)
}

func (pr *PostgresReporter) scanIssues(ctx context.Context, query string, limit int) ([]*QueryIssue, error) {
	rows, err := pr.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return pr.scanRows(rows)
}

func (pr *PostgresReporter) scanRows(rows *sql.Rows) ([]*QueryIssue, error) {
	var issues []*QueryIssue
	for rows.Next() {
		issue := &QueryIssue{}
		var severity string
		var details, suggestedFix, clientIP, database, username, routedTo sql.NullString

		err := rows.Scan(
			&issue.ID,
			&issue.Timestamp,
			&issue.Query,
			&issue.Fingerprint,
			&issue.Reason,
			&details,
			&suggestedFix,
			&severity,
			&clientIP,
			&database,
			&username,
			&issue.Approved,
			&issue.WasBlocked,
			&routedTo,
		)
		if err != nil {
			return nil, err
		}

		issue.Severity = Severity(severity)
		issue.Details = details.String
		issue.SuggestedFix = suggestedFix.String
		issue.ClientIP = clientIP.String
		issue.Database = database.String
		issue.Username = username.String
		issue.RoutedTo = RoutedTo(routedTo.String)

		issues = append(issues, issue)
	}
	return issues, rows.Err()
}

// GetStats returns aggregate statistics
func (pr *PostgresReporter) GetStats(ctx context.Context) (*ReporterStats, error) {
	stats := &ReporterStats{
		BySeverity: make(map[Severity]int64),
	}

	quotedTable := quoteIdentifier(pr.tableName)

	// Total queries
	row := pr.db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", quotedTable))
	if err := row.Scan(&stats.TotalQueries); err != nil {
		return nil, err
	}

	// Approved queries
	row = pr.db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE approved = true", quotedTable))
	if err := row.Scan(&stats.ApprovedQueries); err != nil {
		return nil, err
	}
	stats.RejectedQueries = stats.TotalQueries - stats.ApprovedQueries

	// Blocked vs logged (for rejected queries)
	row = pr.db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE was_blocked = true", quotedTable))
	if err := row.Scan(&stats.BlockedQueries); err != nil {
		return nil, err
	}
	stats.LoggedQueries = stats.RejectedQueries - stats.BlockedQueries

	// By severity
	rows, err := pr.db.QueryContext(ctx, fmt.Sprintf("SELECT severity, COUNT(*) FROM %s GROUP BY severity", quotedTable))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var severity string
		var count int64
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, err
		}
		stats.BySeverity[Severity(severity)] = count
	}

	// Top fingerprints
	rows, err = pr.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT fingerprint, COUNT(*) as cnt, MAX(timestamp) as last_seen
		FROM %s
		GROUP BY fingerprint
		ORDER BY cnt DESC
		LIMIT 10
	`, quotedTable))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var fc FingerprintCount
		if err := rows.Scan(&fc.Fingerprint, &fc.Count, &fc.LastSeen); err != nil {
			return nil, err
		}
		stats.TopFingerprints = append(stats.TopFingerprints, fc)
	}

	return stats, nil
}

// Close closes the reporter (no-op for PostgreSQL as db is shared)
func (pr *PostgresReporter) Close() error {
	return nil
}

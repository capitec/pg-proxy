package reporter

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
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

// defaultIssuesTable is the table the migrations create.
const defaultIssuesTable = "query_issues"

// issueColumns are the columns Report writes, in insertColumns order.
const issueColumns = "id, timestamp, query, fingerprint, reason, details, suggested_fix, severity, client_ip, database_name, username, approved, was_blocked, cache_hit, routed_to"

// issueColumnCount is the number of columns in issueColumns.
const issueColumnCount = 15

// PostgresReporter logs query issues to a PostgreSQL database. Report queues
// the issue and returns; a background writer inserts queued issues in
// batches (see writeQueue).
type PostgresReporter struct {
	db        *sql.DB
	tableName string
	queue     *writeQueue[*QueryIssue]
}

// PostgresConfig holds configuration for PostgreSQL reporter
type PostgresConfig struct {
	DB          *sql.DB
	TableName   string // defaults to "query_issues"
	AutoMigrate bool   // if true, runs migrations automatically
	// Queue sizes the write queue (zero values: defaults).
	Queue QueueOptions
	// MaxOpenConns caps DB's pool (0: DefaultMaxOpenConns).
	MaxOpenConns int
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

	// The migrations create query_issues only. Any other table is created
	// here, and brought up to the columns Report writes, also when
	// migrations ran: a custom REPORTER_TABLE_NAME used to be created by
	// nothing, so every audit write failed.
	if !cfg.AutoMigrate || tableName != defaultIssuesTable {
		if err := pr.ensureTable(ctx); err != nil {
			return nil, fmt.Errorf("failed to create table %s: %w", tableName, err)
		}
	}
	// Fail at startup, not on every write, when the table cannot take the
	// rows Report writes.
	if err := pr.checkTable(ctx); err != nil {
		return nil, fmt.Errorf("reporter table %s is not usable (missing, or lacking columns %s): %w", tableName, issueColumns, err)
	}

	limitPool(cfg.DB, cfg.MaxOpenConns)
	pr.queue = newWriteQueue("query_issues", cfg.Queue, pr.insertBatch)
	return pr, nil
}

// checkTable verifies that the table has every column Report writes.
func (pr *PostgresReporter) checkTable(ctx context.Context) error {
	//nolint:gosec // G201: only the validated table name is formatted in, through quoteIdentifier
	q := fmt.Sprintf("SELECT %s FROM %s LIMIT 0", issueColumns, quoteIdentifier(pr.tableName))
	rows, err := pr.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	return rows.Err()
}

func (pr *PostgresReporter) ensureTable(ctx context.Context) error {
	//nolint:gosec // G201: only the validated table and index names are formatted in, through quoteIdentifier
	query := fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %[1]s (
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
			approved BOOLEAN NOT NULL DEFAULT FALSE,
			was_blocked BOOLEAN NOT NULL DEFAULT FALSE,
			cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
			routed_to VARCHAR(10),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);

		ALTER TABLE %[1]s ADD COLUMN IF NOT EXISTS approved BOOLEAN NOT NULL DEFAULT FALSE;
		ALTER TABLE %[1]s ADD COLUMN IF NOT EXISTS cache_hit BOOLEAN NOT NULL DEFAULT FALSE;
		ALTER TABLE %[1]s ADD COLUMN IF NOT EXISTS routed_to VARCHAR(10);

		CREATE INDEX IF NOT EXISTS %[2]s ON %[1]s(fingerprint);
		CREATE INDEX IF NOT EXISTS %[3]s ON %[1]s(timestamp DESC);
		CREATE INDEX IF NOT EXISTS %[4]s ON %[1]s(severity);
		CREATE INDEX IF NOT EXISTS %[5]s ON %[1]s(was_blocked);
	`, quoteIdentifier(pr.tableName),
		quoteIdentifier("idx_"+pr.tableName+"_fingerprint"),
		quoteIdentifier("idx_"+pr.tableName+"_timestamp"),
		quoteIdentifier("idx_"+pr.tableName+"_severity"),
		quoteIdentifier("idx_"+pr.tableName+"_was_blocked"))

	_, err := pr.db.ExecContext(ctx, query)
	return err
}

// Report queues a query issue to be written and returns at once; it never
// waits for the database. When the queue is full the issue is dropped and
// counted (Dropped), and nil is still returned: the caller is on the query
// path and has nothing better to do with the error.
func (pr *PostgresReporter) Report(_ context.Context, issue *QueryIssue) error {
	if issue.ID == "" {
		issue.ID = uuid.New().String()
	}
	if issue.Timestamp.IsZero() {
		issue.Timestamp = time.Now()
	}
	pr.queue.add(issue)
	return nil
}

// Dropped returns how many issues were dropped because the write queue was
// full.
func (pr *PostgresReporter) Dropped() uint64 { return pr.queue.Dropped() }

// insertBatch writes issues with one multi-row INSERT.
func (pr *PostgresReporter) insertBatch(ctx context.Context, issues []*QueryIssue) error {
	args := make([]any, 0, len(issues)*issueColumnCount)
	for _, issue := range issues {
		// Convert empty RoutedTo to nil for database
		var routedTo *string
		if issue.RoutedTo != RoutedToNone {
			s := string(issue.RoutedTo)
			routedTo = &s
		}
		args = append(args,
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
	}
	//nolint:gosec // G202: only the configured table name (through quoteIdentifier) and $n placeholders are formatted in; values are bound
	q := "INSERT INTO " + quoteIdentifier(pr.tableName) + " (" + issueColumns + ") VALUES " + valuesClause(len(issues), issueColumnCount)
	_, err := pr.db.ExecContext(ctx, q, args...)
	return err
}

// valuesClause renders the placeholders of a multi-row VALUES list:
// ($1, $2), ($3, $4) for 2 rows of 2 columns.
func valuesClause(rows, cols int) string {
	var b strings.Builder
	for r := 0; r < rows; r++ {
		if r > 0 {
			b.WriteString(", ")
		}
		b.WriteByte('(')
		for c := 0; c < cols; c++ {
			if c > 0 {
				b.WriteString(", ")
			}
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(r*cols + c + 1))
		}
		b.WriteByte(')')
	}
	return b.String()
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
		if err = rows.Scan(&severity, &count); err != nil {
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

// Close writes the issues still queued (waiting up to closeTimeout) and
// stops the writer. The database is not closed: it is the caller's.
func (pr *PostgresReporter) Close() error {
	pr.queue.close()
	return nil
}

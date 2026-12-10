package reporter

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"pgproxy/internal/config"

	"github.com/google/uuid"
)

// PostgresMetricsReporter logs query metrics to a PostgreSQL database
type PostgresMetricsReporter struct {
	db        *sql.DB
	tableName string
	queue     *writeQueue[*QueryMetrics]
}

// PostgresMetricsConfig holds configuration for PostgreSQL metrics reporter
type PostgresMetricsConfig struct {
	DB          *sql.DB
	TableName   string // defaults to "query_metrics"
	AutoMigrate bool   // if true, runs migrations automatically
	// Queue sizes the write queue (zero values: defaults).
	Queue QueueOptions
	// MaxOpenConns caps DB's pool (0: DefaultMaxOpenConns).
	MaxOpenConns int
}

// NewPostgresMetricsReporter creates a new PostgreSQL-backed metrics reporter
func NewPostgresMetricsReporter(ctx context.Context, cfg PostgresMetricsConfig) (*PostgresMetricsReporter, error) {
	tableName := cfg.TableName
	if tableName == "" {
		tableName = "query_metrics"
	}

	// Defense-in-depth: validate table name
	if !config.IsValidIdentifier(tableName) {
		return nil, fmt.Errorf("invalid table name: %q (must be a valid SQL identifier)", tableName)
	}

	pm := &PostgresMetricsReporter{
		db:        cfg.DB,
		tableName: tableName,
	}

	// Only ensure table exists if not using migrations
	if !cfg.AutoMigrate {
		if err := pm.ensureTable(ctx); err != nil {
			return nil, fmt.Errorf("failed to create table: %w", err)
		}
	}

	limitPool(cfg.DB, cfg.MaxOpenConns)
	pm.queue = newWriteQueue("query_metrics", cfg.Queue, pm.insertBatch)
	return pm, nil
}

func (pm *PostgresMetricsReporter) ensureTable(ctx context.Context) error {
	quotedTable := quoteIdentifier(pm.tableName)

	//nolint:gosec // G201: only the configured table name is formatted in, through quoteIdentifier; values are bound
	query := fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id UUID PRIMARY KEY,
			timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			fingerprint VARCHAR(64) NOT NULL,
			query_text TEXT,
			database_name VARCHAR(255),
			client_ip VARCHAR(45),
			username VARCHAR(255),
			llm_latency_ms INTEGER,
			backend_latency_ms INTEGER,
			total_latency_ms INTEGER NOT NULL,
			rows_returned BIGINT,
			query_status VARCHAR(20),
			error_message TEXT
		);

		CREATE INDEX IF NOT EXISTS %s ON %s(fingerprint);
		CREATE INDEX IF NOT EXISTS %s ON %s(timestamp DESC);
		CREATE INDEX IF NOT EXISTS %s ON %s(total_latency_ms DESC) WHERE total_latency_ms > 1000;
	`, quotedTable,
		quoteIdentifier("idx_"+pm.tableName+"_fingerprint"), quotedTable,
		quoteIdentifier("idx_"+pm.tableName+"_timestamp"), quotedTable,
		quoteIdentifier("idx_"+pm.tableName+"_total_latency"), quotedTable)

	_, err := pm.db.ExecContext(ctx, query)
	return err
}

// metricsColumns are the columns ReportMetrics writes.
const metricsColumns = "id, timestamp, fingerprint, query_text, database_name, client_ip, username, llm_latency_ms, backend_latency_ms, total_latency_ms, rows_returned, query_status, error_message"

// metricsColumnCount is the number of columns in metricsColumns.
const metricsColumnCount = 13

// ReportMetrics queues query performance metrics to be written and returns
// at once; see PostgresReporter.Report.
func (pm *PostgresMetricsReporter) ReportMetrics(_ context.Context, metrics *QueryMetrics) error {
	if metrics.ID == "" {
		metrics.ID = uuid.New().String()
	}
	if metrics.Timestamp.IsZero() {
		metrics.Timestamp = time.Now()
	}
	pm.queue.add(metrics)
	return nil
}

// Dropped returns how many metrics were dropped because the write queue was
// full.
func (pm *PostgresMetricsReporter) Dropped() uint64 { return pm.queue.Dropped() }

// insertBatch writes metrics with one multi-row INSERT.
func (pm *PostgresMetricsReporter) insertBatch(ctx context.Context, batch []*QueryMetrics) error {
	args := make([]any, 0, len(batch)*metricsColumnCount)
	for _, m := range batch {
		args = append(args,
			m.ID,
			m.Timestamp,
			m.Fingerprint,
			m.QueryText,
			m.Database,
			m.ClientIP,
			m.Username,
			m.LLMLatencyMs,
			m.BackendLatency,
			m.TotalLatencyMs,
			m.RowsReturned,
			m.QueryStatus,
			m.ErrorMessage,
		)
	}
	//nolint:gosec // G202: only the configured table name (through quoteIdentifier) and $n placeholders are formatted in; values are bound
	q := "INSERT INTO " + quoteIdentifier(pm.tableName) + " (" + metricsColumns + ") VALUES " + valuesClause(len(batch), metricsColumnCount)
	_, err := pm.db.ExecContext(ctx, q, args...)
	return err
}

// GetMetrics retrieves recent metrics
func (pm *PostgresMetricsReporter) GetMetrics(ctx context.Context, limit int) ([]*QueryMetrics, error) {
	//nolint:gosec // G201: only the configured table name is formatted in, through quoteIdentifier; values are bound
	query := fmt.Sprintf(`
		SELECT id, timestamp, fingerprint, query_text, database_name, client_ip, username, llm_latency_ms, backend_latency_ms, total_latency_ms, rows_returned, query_status, error_message
		FROM %s
		ORDER BY timestamp DESC
		LIMIT $1
	`, quoteIdentifier(pm.tableName))

	rows, err := pm.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return pm.scanRows(rows)
}

// GetMetricsByFingerprint gets metrics for a specific query pattern
func (pm *PostgresMetricsReporter) GetMetricsByFingerprint(ctx context.Context, fingerprint string, limit int) ([]*QueryMetrics, error) {
	//nolint:gosec // G201: only the configured table name is formatted in, through quoteIdentifier; values are bound
	query := fmt.Sprintf(`
		SELECT id, timestamp, fingerprint, query_text, database_name, client_ip, username, llm_latency_ms, backend_latency_ms, total_latency_ms, rows_returned, query_status, error_message
		FROM %s
		WHERE fingerprint = $1
		ORDER BY timestamp DESC
		LIMIT $2
	`, quoteIdentifier(pm.tableName))

	rows, err := pm.db.QueryContext(ctx, query, fingerprint, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	return pm.scanRows(rows)
}

func (pm *PostgresMetricsReporter) scanRows(rows *sql.Rows) ([]*QueryMetrics, error) {
	var metrics []*QueryMetrics
	for rows.Next() {
		m := &QueryMetrics{}
		var queryText, database, clientIP, username, errorMsg sql.NullString
		var llmLatency, backendLatency sql.NullInt64
		var rowsReturned sql.NullInt64
		var status string

		err := rows.Scan(
			&m.ID,
			&m.Timestamp,
			&m.Fingerprint,
			&queryText,
			&database,
			&clientIP,
			&username,
			&llmLatency,
			&backendLatency,
			&m.TotalLatencyMs,
			&rowsReturned,
			&status,
			&errorMsg,
		)
		if err != nil {
			return nil, err
		}

		m.QueryText = queryText.String
		m.Database = database.String
		m.ClientIP = clientIP.String
		m.Username = username.String
		m.QueryStatus = QueryStatus(status)
		m.ErrorMessage = errorMsg.String

		// Convert sql.NullInt64 to *int
		if llmLatency.Valid {
			v := int(llmLatency.Int64)
			m.LLMLatencyMs = &v
		}
		if backendLatency.Valid {
			v := int(backendLatency.Int64)
			m.BackendLatency = &v
		}
		if rowsReturned.Valid {
			v := rowsReturned.Int64
			m.RowsReturned = &v
		}

		metrics = append(metrics, m)
	}
	return metrics, rows.Err()
}

// GetAverageLatency returns average latency metrics for a time window
func (pm *PostgresMetricsReporter) GetAverageLatency(ctx context.Context, since time.Time) (*LatencyStats, error) {
	//nolint:gosec // G201: only the configured table name is formatted in, through quoteIdentifier; values are bound
	query := fmt.Sprintf(`
		SELECT
			COUNT(*) as total_queries,
			AVG(llm_latency_ms) as avg_llm,
			AVG(backend_latency_ms) as avg_backend,
			AVG(total_latency_ms) as avg_total,
			PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY total_latency_ms) as p50,
			PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms) as p95,
			PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY total_latency_ms) as p99
		FROM %s
		WHERE timestamp >= $1
	`, quoteIdentifier(pm.tableName))

	stats := &LatencyStats{}
	var avgLLM, avgBackend sql.NullFloat64

	err := pm.db.QueryRowContext(ctx, query, since).Scan(
		&stats.TotalQueries,
		&avgLLM,
		&avgBackend,
		&stats.AvgTotalLatency,
		&stats.P50TotalLatency,
		&stats.P95TotalLatency,
		&stats.P99TotalLatency,
	)
	if err != nil {
		return nil, err
	}

	if avgLLM.Valid {
		stats.AvgLLMLatencyMs = avgLLM.Float64
	}
	if avgBackend.Valid {
		stats.AvgBackendLatency = avgBackend.Float64
	}

	return stats, nil
}

// Close writes the metrics still queued (waiting up to closeTimeout) and
// stops the writer. The database is not closed: it is the caller's.
func (pm *PostgresMetricsReporter) Close() error {
	pm.queue.close()
	return nil
}

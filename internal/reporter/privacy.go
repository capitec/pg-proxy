package reporter

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"pgproxy/internal/redact"
)

// StorableLLMText returns the LLM's details and suggested fix as they may be
// stored (query_issues, the approval cache) and logged. The LLM echoes the
// query's literals in both, so unless storeRaw (STORE_RAW_QUERY) is set,
// constants are removed: the fix is normalized when it parses as SQL, and
// quoted strings and numbers are redacted from the details.
func StorableLLMText(details, suggestedFix string, storeRaw bool) (string, string) {
	if storeRaw {
		return details, suggestedFix
	}
	return redact.Literals(details), redact.SQLOrDrop(suggestedFix)
}

// WarnSharedReporterDB logs a startup warning when the reporter writes to
// the backend database with the backend's own credentials: the audit trail
// then lives next to the data it describes and is written by a role that can
// read everything. REPORTER_DB_URL unset is the same case, since the backend
// URL is then used.
func WarnSharedReporterDB(reporterURL, backendURL string, explicitlySet bool) {
	if explicitlySet && !sameDatabaseAndRole(reporterURL, backendURL) {
		return
	}
	reason := "REPORTER_DB_URL equals the backend URL"
	if !explicitlySet {
		reason = "REPORTER_DB_URL is not set, so the backend URL is used"
	}
	slog.Warn("reporter writes to the backend database with the backend credentials",
		"reason", reason,
		"recommendation", "set REPORTER_DB_URL to a separate database or a dedicated role with INSERT only on query_issues and query_metrics (plus DELETE if REPORTER_RETENTION_DAYS is set)",
	)
}

// sameDatabaseAndRole compares two connection URLs by user, host, port and
// database, ignoring the password and parameters.
func sameDatabaseAndRole(a, b string) bool {
	if a == b {
		return true
	}
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return ua.User.Username() == ub.User.Username() &&
		strings.EqualFold(ua.Hostname(), ub.Hostname()) &&
		ua.Port() == ub.Port() &&
		strings.TrimPrefix(ua.Path, "/") == strings.TrimPrefix(ub.Path, "/")
}

// RetentionInterval is how often old reporter rows are deleted.
const RetentionInterval = time.Hour

// retentionBatch bounds one DELETE so a large backlog does not hold locks
// for long.
const retentionBatch = 10000

// StartRetention deletes rows older than days from each table, now and then
// every interval, until ctx is done. days <= 0 does nothing (keep
// everything). Table names must already be validated identifiers.
func StartRetention(ctx context.Context, db *sql.DB, tables []string, days int, interval time.Duration) {
	if days <= 0 || db == nil {
		return
	}
	slog.Info("reporter retention enabled", "days", days, "tables", tables, "interval", interval)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			for _, table := range tables {
				n, err := DeleteOlderThan(ctx, db, table, days)
				if err != nil {
					slog.Warn("reporter retention delete failed", "table", table, "error", err)
					continue
				}
				if n > 0 {
					slog.Info("reporter retention deleted old rows", "table", table, "rows", n)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// DeleteOlderThan deletes rows whose timestamp is more than days old, in
// batches, and returns how many were deleted.
func DeleteOlderThan(ctx context.Context, db *sql.DB, table string, days int) (int64, error) {
	//nolint:gosec // G201: table goes through quoteIdentifier and the batch size is a constant; days is bound
	q := fmt.Sprintf(`DELETE FROM %[1]s WHERE ctid IN (
		SELECT ctid FROM %[1]s WHERE timestamp < NOW() - make_interval(days => $1) LIMIT %[2]d)`,
		quoteIdentifier(table), retentionBatch)
	var total int64
	for {
		res, err := db.ExecContext(ctx, q, days)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < retentionBatch {
			return total, nil
		}
	}
}

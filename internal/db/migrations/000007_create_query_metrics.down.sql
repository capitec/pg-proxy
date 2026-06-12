-- Remove query_metrics table
DROP INDEX IF EXISTS idx_query_metrics_time_db;
DROP INDEX IF EXISTS idx_query_metrics_backend_latency;
DROP INDEX IF EXISTS idx_query_metrics_llm_latency;
DROP INDEX IF EXISTS idx_query_metrics_total_latency;
DROP INDEX IF EXISTS idx_query_metrics_client_ip;
DROP INDEX IF EXISTS idx_query_metrics_database;
DROP INDEX IF EXISTS idx_query_metrics_timestamp;
DROP INDEX IF EXISTS idx_query_metrics_fingerprint;

DROP TABLE IF EXISTS query_metrics;

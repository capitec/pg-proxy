-- Drop statistics tables
DROP FUNCTION IF EXISTS refresh_top_query_issues();
DROP MATERIALIZED VIEW IF EXISTS top_query_issues;
DROP TABLE IF EXISTS query_issue_stats CASCADE;

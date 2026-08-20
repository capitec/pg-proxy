package tds

import "strings"

// SkipAnalysis reports whether a T-SQL batch is session/tooling traffic
// that should bypass analysis (the TDS analog of the pgwire system-query
// skip list). sqlcmd, SSMS and drivers emit these constantly on connect.
func SkipAnalysis(sql string) bool {
	q := strings.ToLower(strings.TrimSpace(sql))
	if q == "" {
		return true
	}
	prefixes := []string{
		"set ",      // session options (sqlcmd sends several on connect)
		"use ",      // database switch
		"declare @", // local tooling scratch
		"select @@", // @@version, @@spid, @@trancount probes
		"exec sp_",  // sp_reset_connection and friends
		"execute sp_",
		"dbcc ",
		"print ",
		"if @@trancount",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(q, p) {
			return true
		}
	}
	return false
}

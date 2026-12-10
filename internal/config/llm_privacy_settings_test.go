package config

import "testing"

func TestLoadFromEnv_LLMPrivacyDefaults(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLMSendRawQuery {
		t.Error("LLM_SEND_RAW_QUERY defaults to true")
	}
	if cfg.PortkeyAllowHTTP {
		t.Error("PORTKEY_ALLOW_HTTP defaults to true")
	}
	if !cfg.AnalysisClientPrivileges {
		t.Error("ANALYSIS_CLIENT_PRIVILEGES defaults to false")
	}
	if cfg.ReporterRetentionDays != 0 {
		t.Errorf("REPORTER_RETENTION_DAYS default = %d, want 0", cfg.ReporterRetentionDays)
	}
}

func TestLoadFromEnv_LLMPrivacyOptIns(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	t.Setenv("LLM_SEND_RAW_QUERY", "true")
	t.Setenv("PORTKEY_ALLOW_HTTP", "true")
	t.Setenv("REPORTER_RETENTION_DAYS", "30")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LLMSendRawQuery || !cfg.PortkeyAllowHTTP || cfg.ReporterRetentionDays != 30 {
		t.Errorf("opt-ins not applied: raw=%v http=%v retention=%d", cfg.LLMSendRawQuery, cfg.PortkeyAllowHTTP, cfg.ReporterRetentionDays)
	}
}

func TestLoadFromEnv_NegativeRetentionRejected(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	t.Setenv("REPORTER_RETENTION_DAYS", "-1")
	if _, err := LoadFromEnv(); err == nil {
		t.Error("negative REPORTER_RETENTION_DAYS accepted")
	}
}

func TestLoadFromEnv_AnalysisClientPrivilegesOptOut(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	t.Setenv("ANALYSIS_CLIENT_PRIVILEGES", "false")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AnalysisClientPrivileges {
		t.Error("ANALYSIS_CLIENT_PRIVILEGES=false not applied")
	}
}

func TestLoadFromEnv_ConfigGeneratorSampleDataOptIn(t *testing.T) {
	t.Setenv("PG_BACKEND_URL", testBackendURL)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConfigGeneratorAllowSampleData {
		t.Error("CONFIG_GENERATOR_ALLOW_SAMPLE_DATA defaults to true")
	}

	t.Setenv("CONFIG_GENERATOR_ALLOW_SAMPLE_DATA", "true")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ConfigGeneratorAllowSampleData {
		t.Error("CONFIG_GENERATOR_ALLOW_SAMPLE_DATA=true not applied")
	}
}

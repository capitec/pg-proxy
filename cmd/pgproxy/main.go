// Package main is the entry point for the pgproxy PostgreSQL proxy server.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/auth"
	"pgproxy/internal/cache"
	"pgproxy/internal/cache/vstore"
	"pgproxy/internal/config"
	dbPkg "pgproxy/internal/db"
	"pgproxy/internal/logging"
	"pgproxy/internal/masking"
	"pgproxy/internal/metadata"
	"pgproxy/internal/pgauth"
	"pgproxy/internal/proxy"
	"pgproxy/internal/reporter"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck())
	}

	envFile, err := loadEnvFile()
	if err != nil {
		slog.Error("failed to load environment file", "error", err)
		os.Exit(1)
	}

	// Load configuration
	cfg, err := config.LoadFromEnv()
	if err != nil {
		slog.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	// Setup logging based on config
	logging.Setup(cfg.LogLevel, cfg.LogFormat)
	if envFile != "" {
		slog.Info("loaded environment file", "path", envFile)
	}

	ctx := context.Background()

	// Check for config generator mode
	if cfg.ConfigGeneratorMode {
		runConfigGenerator(ctx, cfg)
		return
	}

	slog.Info("configuration loaded",
		"listen_addr", cfg.ListenAddr,
		"health_check_addr", cfg.HealthCheckAddr,
		"mode", cfg.Mode,
		"database_type", cfg.DatabaseType,
		"reporter_type", cfg.ReporterType,
		"log_level", cfg.LogLevel,
		"log_format", cfg.LogFormat,
		"analysis_enabled", cfg.AnalysisEnabled,
		"masking_enabled", cfg.MaskingEnabled,
	)

	// Initialize components
	db := mustConnectDB(cfg)
	defer func() {
		if err := db.Close(); err != nil {
			slog.Warn("failed to close database connection", "error", err)
		}
	}()

	rep := initReporter(ctx, cfg)
	if rep != nil {
		defer func() {
			if err := rep.Close(); err != nil {
				slog.Warn("failed to close reporter", "error", err)
			}
		}()
	}

	metricsRep := initMetricsReporter(ctx, cfg)
	if metricsRep != nil {
		defer func() {
			if err := metricsRep.Close(); err != nil {
				slog.Warn("failed to close metrics reporter", "error", err)
			}
		}()
	}

	approvalCache, metadataCache, inferenceCache, valkeyStore := initCache(ctx, cfg)
	defer func() {
		if err := approvalCache.Close(); err != nil {
			slog.Warn("failed to close cache", "error", err)
		}
	}()

	analyzer := initAnalyzer(ctx, cfg, db, valkeyStore)
	if analyzer != nil {
		defer func() {
			if err := analyzer.Close(); err != nil {
				slog.Warn("failed to close analyzer", "error", err)
			}
		}()
	}

	masker := initMasking(ctx, cfg, db, metadataCache, inferenceCache)
	if masker != nil {
		defer func() {
			if err := masker.Close(); err != nil {
				slog.Warn("failed to close masker", "error", err)
			}
		}()
	}

	authenticator := initAuth(ctx, cfg)
	tlsConfig := initTLS(cfg)
	queryFilter := initQueryFilter(cfg)

	// Create and start proxy
	proxyCfg := buildProxyConfig(cfg, proxyComponents{
		analyzer:      analyzer,
		approvalCache: approvalCache,
		reporter:      rep,
		metrics:       metricsRep,
		masker:        masker,
		authenticator: authenticator,
		tlsConfig:     tlsConfig,
		queryFilter:   queryFilter,
	})
	backendSSLMode, shuntSSLMode := proxyCfg.BackendSSLMode, proxyCfg.ShuntSSLMode
	if len(cfg.ProxyProtocolTrustedCIDRs) > 0 {
		slog.Info("PROXY protocol enabled for trusted peers", "cidrs", cfg.ProxyProtocolTrustedCIDRs)
	}
	p := proxy.New(proxyCfg)

	// Log startup info
	logAttrs := []any{
		"listen_addr", cfg.ListenAddr,
		"backend_addr", parseBackendAddr(cfg.BackendURL),
		"backend_sslmode", backendSSLMode,
		"mode", cfg.Mode,
	}
	if cfg.Mode == config.ModeShunt {
		logAttrs = append(logAttrs, "shunt_addr", parseBackendAddr(cfg.ShuntNodeURL))
		logAttrs = append(logAttrs, "shunt_sslmode", shuntSSLMode)
	}
	if cfg.TLSEnabled {
		logAttrs = append(logAttrs, "client_tls", "enabled")
	}
	if queryFilter != nil && queryFilter.IsEnabled() {
		logAttrs = append(logAttrs, "query_filter", "enabled", "pattern_count", len(cfg.QueryFilterPatterns))
	}
	slog.Info("starting proxy server", logAttrs...)

	logSecurityWarnings(cfg, backendSSLMode)

	// Start HTTP health check server
	healthServer := startHealthCheckServer(cfg, db)
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := healthServer.Shutdown(shutdownCtx); err != nil {
			slog.Warn("health check server shutdown error", "error", err)
		}
	}()

	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// Run server in goroutine
	errChan := make(chan error, 1)
	go func() {
		errChan <- p.ListenAndServe()
	}()

	// Wait for signal or error
	select {
	case sig := <-sigChan:
		slog.Info("received signal, draining connections", "signal", sig, "timeout", cfg.ShutdownDrainTimeout)
		// Stop accepting, let open sessions finish, then write the queued
		// reports, before the deferred closes release what sessions use.
		drainCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownDrainTimeout)
		if left := p.Shutdown(drainCtx); left > 0 {
			slog.Warn("shutdown drain timed out; closing open sessions", "sessions", left)
		}
		cancel()
		p.FlushReports(5 * time.Second)
		// Graceful exit - deferred cleanup will run and coverage will be written
	case err := <-errChan:
		if err != nil {
			slog.Error("proxy server error", "error", err)
			os.Exit(1)
		}
	}
}

// proxyComponents are the initialised parts main hands to the proxy.
type proxyComponents struct {
	analyzer      agent.Agent
	approvalCache cache.ApprovalCache
	reporter      reporter.Reporter
	metrics       reporter.MetricsReporter
	masker        *masking.Service
	authenticator proxy.Authenticator
	tlsConfig     *tls.Config
	queryFilter   *proxy.QueryFilter
}

// buildProxyConfig turns the loaded configuration and initialised components
// into the proxy's Config. It exits on an invalid sslmode or backend TLS
// setting, as main did inline.
func buildProxyConfig(cfg *config.Config, c proxyComponents) proxy.Config {
	// Note: We only pass masker to Config if it's not nil to avoid the
	// nil interface gotcha where a nil concrete type assigned to an interface
	// results in a non-nil interface value.
	backendUser, backendPassword, backendDatabase := parseCredentials(cfg.BackendURL)
	backendSSLMode := mustParseSSLMode(cfg.BackendURL, "PG_BACKEND_URL")
	shuntUser, shuntPassword, shuntDatabase := parseCredentials(cfg.ShuntNodeURL)
	shuntSSLMode := mustParseSSLMode(cfg.ShuntNodeURL, "SHUNT_NODE_URL")
	backendTLSConfig, shuntTLSConfig := initBackendTLS(cfg, backendSSLMode, shuntSSLMode)

	proxyCfg := proxy.Config{
		ListenAddr:                   cfg.ListenAddr,
		BackendAddr:                  parseBackendAddr(cfg.BackendURL),
		BackendSSLMode:               backendSSLMode,
		BackendUser:                  backendUser,
		BackendPassword:              backendPassword,
		BackendDatabase:              backendDatabase,
		ShuntAddr:                    parseBackendAddr(cfg.ShuntNodeURL),
		ShuntSSLMode:                 shuntSSLMode,
		ShuntUser:                    shuntUser,
		ShuntPassword:                shuntPassword,
		ShuntDatabase:                shuntDatabase,
		Mode:                         cfg.Mode,
		Analyzer:                     c.analyzer,
		Cache:                        c.approvalCache,
		Reporter:                     c.reporter,
		MetricsReporter:              c.metrics,
		TLSConfig:                    c.tlsConfig,
		BackendTLSConfig:             backendTLSConfig,
		ShuntTLSConfig:               shuntTLSConfig,
		RequireClientTLS:             cfg.RequireClientTLS,
		MaxConnsPerIPPerMin:          cfg.MaxConnsPerIPPerMin,
		MaxPreAuthConns:              cfg.MaxPreAuthConns,
		MaxConnsPerIP:                cfg.MaxConnsPerIP,
		MaxMessageSize:               uint32(cfg.MaxMessageSizeMB) * 1024 * 1024, //nolint:gosec // G115: config validation bounds MAX_MESSAGE_SIZE_MB to 1..1024
		StoreRawQuery:                cfg.StoreRawQuery,
		AllowMD5Auth:                 cfg.AllowMD5Auth,
		AllowInsecureBackendPassword: cfg.AllowInsecureBackendPassword,
		ShuntAsServiceAccount:        cfg.ShuntAsServiceAccount,
		BackendAuthStrict:            cfg.BackendAuthStrict,
		BackendDialTimeout:           cfg.BackendDialTimeout,
		BackendStartupTimeout:        cfg.BackendStartupTimeout,
		ProxyProtocolTrustedCIDRs:    cfg.ProxyProtocolTrustedCIDRs,
		AnalysisFailClosed:           cfg.AnalysisFailureMode == config.AnalysisFailClosed,
	}
	if c.masker != nil {
		proxyCfg.Masker = c.masker
	}
	if c.authenticator != nil {
		proxyCfg.Authenticator = c.authenticator
		proxyCfg.AllowedDatabases = cfg.OIDCAllowedDatabases
		proxyCfg.Session = proxy.SessionPolicy{
			AllowJWTWithoutTLS: cfg.AllowJWTWithoutTLS,
			MaxSessionLifetime: cfg.MaxSessionLifetime,
			RoleClaim:          cfg.OIDCRoleClaim,
			RoleMap:            cfg.OIDCRoleMap,
			AllowedPGRoles:     cfg.OIDCAllowedPGRoles,
		}
	}
	if c.queryFilter != nil {
		proxyCfg.QueryFilter = c.queryFilter
	}
	return proxyCfg
}

// logSecurityWarnings logs the startup warnings for disabled or weakened
// security settings, so operators notice misconfigurations.
func logSecurityWarnings(cfg *config.Config, backendSSLMode string) {
	if cfg.PortkeyCACertPath == "" {
		if _, err := os.Stat("asgard.capi.pem"); err == nil {
			slog.Warn("asgard.capi.pem is no longer used by default: Portkey uses the system CA pool. Set PORTKEY_CA_CERT_PATH=asgard.capi.pem to keep trusting it")
		}
	}
	if !cfg.AuthEnabled {
		slog.Warn("SECURITY: JWT/OIDC authentication is disabled — all clients are trusted")
	}
	if cfg.AuthEnabled && len(cfg.OIDCAllowedDatabases) == 0 {
		slog.Warn("SECURITY: OIDC_ALLOWED_DATABASES not set (or \"*\") — JWT users can access any database the service account can reach (allowed only because OIDC_REQUIRE_ALLOWLISTS=false)")
	}
	if cfg.AuthEnabled && len(cfg.OIDCAllowedRoles) == 0 {
		slog.Warn("SECURITY: OIDC_ALLOWED_ROLES not set (or \"*\") — any user with a valid token for the audience is admitted as the service account (allowed only because OIDC_REQUIRE_ALLOWLISTS=false)")
	}
	if cfg.AuthEnabled && cfg.AllowJWTWithoutTLS {
		slog.Warn("SECURITY: ALLOW_JWT_WITHOUT_TLS=true — clients may send their JWT over an unencrypted connection")
	}
	if cfg.AuthEnabled && cfg.OIDCAllowHTTPDiscovery {
		slog.Warn("SECURITY: OIDC_ALLOW_HTTP_DISCOVERY=true — the OIDC discovery document may be fetched over plain http")
	}
	if cfg.AuthEnabled && cfg.OIDCRoleClaim == "" {
		slog.Info("JWT users share the backend service role; server activity views and backend signal functions are refused (set OIDC_ROLE_CLAIM for per-user roles)")
	}
	if cfg.AnalysisEnabled && cfg.AnalysisFailureMode == config.AnalysisFailClosed {
		slog.Warn("ANALYSIS_FAILURE_MODE=closed — queries are refused whenever LLM analysis fails or times out")
	}
	if !cfg.TLSEnabled {
		slog.Warn("SECURITY: client TLS is disabled — connections are unencrypted")
	}
	if !cfg.MaskingEnabled {
		slog.Warn("SECURITY: data masking is disabled — sensitive columns are exposed")
	}
	warnSSLMode("backend", backendSSLMode, cfg.BackendCAPath != "")
	if cfg.ShuntNodeURL != "" {
		if mode, err := parseSSLMode(cfg.ShuntNodeURL); err == nil {
			warnSSLMode("shunt node", mode, cfg.BackendCAPath != "")
		}
	}
	if cfg.Mode == config.ModeShunt && !cfg.AuthEnabled && cfg.ShuntAsServiceAccount {
		slog.Warn("SECURITY: SHUNT_RUN_AS_SERVICE_ACCOUNT=true — shunted queries run with the shunt account's privileges, not the client's; any client can reach them by sending a query the analysis shunts")
	}
}

// warnSSLMode warns about a backend connection (who) that is unencrypted or
// does not verify the certificate. A URL without sslmode is disable.
func warnSSLMode(who, mode string, hasCA bool) {
	switch {
	case mode == "disable":
		slog.Warn("SECURITY: " + who + " sslmode=disable (or no sslmode) — " + who + " connection is unencrypted (allowed only because REQUIRE_BACKEND_TLS=false)")
	case (mode == "allow" || mode == "prefer" || mode == "require") && !hasCA:
		slog.Warn("SECURITY: " + who + " sslmode=" + mode + " — " + who + " certificate is NOT verified (use verify-full with PG_BACKEND_CA_PATH; allowed only because REQUIRE_BACKEND_TLS=false)")
	}
}

func mustConnectDB(cfg *config.Config) *sql.DB {
	ctx := context.Background()

	var db *sql.DB
	var err error

	if cfg.RedshiftIAMAuth {
		// Redshift IAM uses temporary credentials embedded in the DSN once — the
		// Redshift driver does not support BeforeConnect-style refresh, and Redshift
		// credentials are longer-lived (1h default). One-shot is acceptable here.
		connURL, applyErr := pgauth.ApplyRedshiftIAMAuthToConnectionString(ctx, cfg, cfg.BackendURL)
		if applyErr != nil {
			slog.Error("failed to apply Redshift IAM authentication", "error", applyErr)
			os.Exit(1)
		}
		db, err = sql.Open("pgx", connURL)
	} else {
		// pgauth.OpenDB handles both plain password auth (PostgreSQLIAMAuth=false)
		// and RDS IAM auth (PostgreSQLIAMAuth=true). In the IAM case it uses
		// BeforeConnect to regenerate the token on every new physical connection,
		// preventing auth failures after the 15-minute token expiry.
		db, err = pgauth.OpenDB(ctx, cfg, cfg.BackendURL)
	}

	if err != nil {
		slog.Error("failed to connect to database", "error", err)
		os.Exit(1)
	}
	if err := db.PingContext(ctx); err != nil {
		slog.Error("failed to ping database", "error", err)
		os.Exit(1)
	}

	switch {
	case cfg.PostgreSQLIAMAuth:
		slog.Info("connected to backend database",
			"auth_method", "iam",
			"username", cfg.PostgreSQLIAMUsername,
			"region", cfg.PostgreSQLAWSRegion,
		)
	case cfg.RedshiftIAMAuth:
		slog.Info("connected to backend database",
			"auth_method", "redshift_iam",
			"cluster", cfg.RedshiftClusterID,
			"username", cfg.RedshiftIAMUsername,
			"region", cfg.RedshiftAWSRegion,
		)
	default:
		slog.Info("connected to backend database",
			"auth_method", "password",
		)
	}

	return db
}

func initReporter(ctx context.Context, cfg *config.Config) reporter.Reporter {
	switch cfg.ReporterType {
	case "postgres":
		reporterDB, err := pgauth.OpenDB(ctx, cfg, cfg.ReporterDBURL)
		if err != nil {
			slog.Error("failed to open reporter database", "error", err)
			os.Exit(1)
		}

		// Run database migrations with a separate connection
		migrationDB, err := pgauth.OpenDB(ctx, cfg, cfg.ReporterDBURL)
		if err != nil {
			slog.Error("failed to connect for migrations", "error", err)
			os.Exit(1)
		}
		dbPkg.MustMigrate(migrationDB, "pgproxy")
		if err = migrationDB.Close(); err != nil {
			slog.Warn("failed to close migration connection", "error", err)
		}

		rep, err := reporter.NewPostgresReporter(ctx, reporter.PostgresConfig{
			DB:          reporterDB,
			TableName:   cfg.ReporterTableName,
			AutoMigrate: true,
		})
		if err != nil {
			slog.Error("failed to create PostgreSQL reporter", "error", err)
			os.Exit(1)
		}
		slog.Info("PostgreSQL reporter initialized", "table", cfg.ReporterTableName)
		reporter.WarnSharedReporterDB(cfg.ReporterDBURL, cfg.BackendURL, cfg.ReporterDBURLSet)
		reporter.StartRetention(ctx, reporterDB, []string{cfg.ReporterTableName, "query_metrics"},
			cfg.ReporterRetentionDays, reporter.RetentionInterval)
		return rep

	case "log":
		slog.Info("log reporter initialized")
		return reporter.NewLogReporter(10000)

	case "none":
		slog.Info("reporter disabled")
		return nil

	default:
		slog.Error("unknown reporter type", "type", cfg.ReporterType)
		os.Exit(1)
		return nil
	}
}

func initMetricsReporter(ctx context.Context, cfg *config.Config) reporter.MetricsReporter {
	// Only initialize metrics reporter if we have a PostgreSQL reporter
	// Metrics are stored in the same database as issue reporting
	if cfg.ReporterType != "postgres" {
		slog.Info("metrics reporter disabled", "reason", "requires postgres reporter")
		return nil
	}

	metricsDB, err := pgauth.OpenDB(ctx, cfg, cfg.ReporterDBURL)
	if err != nil {
		slog.Error("failed to open metrics database", "error", err)
		os.Exit(1)
	}

	metricsRep, err := reporter.NewPostgresMetricsReporter(ctx, reporter.PostgresMetricsConfig{
		DB:          metricsDB,
		TableName:   "query_metrics",
		AutoMigrate: true, // Migrations already ran for query_issues, will skip existing tables
	})
	if err != nil {
		slog.Error("failed to create PostgreSQL metrics reporter", "error", err)
		os.Exit(1)
	}
	slog.Info("PostgreSQL metrics reporter initialized", "table", "query_metrics")
	return metricsRep
}

func initCache(ctx context.Context, cfg *config.Config) (cache.ApprovalCache, masking.MetadataCache, masking.InferredMaskingCache, *vstore.Store) {
	if cfg.ValkeyURL != "" {
		vc, err := cache.NewValkeyApprovalCache(ctx, cache.ValkeyConfig{
			URL:              cfg.ValkeyURL,
			KeyPrefix:        cfg.ValkeyKeyPrefix,
			HMACKey:          cfg.ValkeyHMACKey,
			PreviousHMACKeys: cfg.ValkeyHMACPreviousKeys,
			MaxValueBytes:    cfg.ValkeyMaxValueBytes,
			ClusterMode:      cfg.ValkeyClusterMode,
			IAMAuth:          cfg.ValkeyIAMAuth,
			IAMUsername:      cfg.ValkeyIAMUsername,
			CacheName:        cfg.ValkeyCacheName,
			AWSConfig:        cfg,
			TLSSkipVerify:    cfg.ValkeyTLSSkipVerify,
		})
		if err != nil {
			slog.Warn("failed to connect to Valkey, falling back to in-memory cache",
				"url", config.RedactURL(cfg.ValkeyURL),
				"iam_auth", cfg.ValkeyIAMAuth,
				"error", err,
			)
			return cache.NewMemoryApprovalCache(), masking.NewMemoryMetadataCache(), masking.NewMemoryInferenceCache(), nil
		}
		logAttrs := []any{"url", config.RedactURL(cfg.ValkeyURL)}
		if cfg.ValkeyIAMAuth {
			logAttrs = append(logAttrs, "iam_auth", true, "username", cfg.ValkeyIAMUsername)
			if cfg.ValkeyAssumeRoleARN != "" {
				logAttrs = append(logAttrs, "assumed_role", cfg.ValkeyAssumeRoleARN)
			}
		}
		slog.Info("connected to Valkey", logAttrs...)

		// Every Valkey user shares the approval cache's connection, key
		// prefix, value signing and size cap.
		store := vc.Store()
		if !store.Signed() {
			slog.Warn("VALKEY_HMAC_KEY is not set: Valkey cache contents (query approvals, metadata, masking inferences) are trusted without verification; anyone who can write to Valkey can influence approval and masking decisions",
				"key_prefix", store.Prefix())
		}

		// Create metadata cache using the same Valkey client
		metaCache := masking.NewValkeyMetadataCacheWithStore(store)
		slog.Info("metadata caching enabled via Valkey")

		// Create inference cache using the same Valkey client
		inferenceCache := masking.NewValkeyInferenceCacheWithStore(store)
		slog.Info("inference caching enabled via Valkey")

		return vc, metaCache, inferenceCache, store
	}

	slog.Info("using in-memory caches", "reason", "VALKEY_URL not set")
	return cache.NewMemoryApprovalCache(), masking.NewMemoryMetadataCache(), masking.NewMemoryInferenceCache(), nil
}

func initAnalyzer(ctx context.Context, cfg *config.Config, db *sql.DB, valkeyStore *vstore.Store) agent.Agent {
	// If analysis is disabled, return nil
	if !cfg.AnalysisEnabled {
		slog.Info("query analysis disabled")
		return nil
	}

	switch cfg.DatabaseType {
	case "postgresql":
		// Create cache pool for multi-database support
		// The pool uses BackendURL credentials as the base connection.
		// These credentials must have permission to access all databases that clients may connect to.
		var poolOpts *metadata.PoolOptions
		if valkeyStore != nil {
			poolOpts = &metadata.PoolOptions{
				ValkeyStore:  valkeyStore,
				CacheTTL:     cfg.MetadataCacheTTL,
				Config:       cfg,
				MaxDatabases: cfg.MetadataMaxDatabases,
			}
			slog.Info("agent metadata pool enabled via Valkey (per-database caching)",
				"ttl", cfg.MetadataCacheTTL,
			)
		} else {
			poolOpts = &metadata.PoolOptions{
				Config:       cfg,
				MaxDatabases: cfg.MetadataMaxDatabases,
			}
			slog.Info("agent metadata pool using in-memory cache (per-database)")
		}

		cachePool := metadata.NewCachePool(cfg.BackendURL, poolOpts)

		a, err := agent.NewPostgreSQLAgent(ctx, db, cachePool, cfg)
		if err != nil {
			slog.Warn("failed to create PostgreSQL agent, analysis disabled", "error", err)
			return nil
		}
		slog.Info("PostgreSQL analysis agent initialized", "persona", "Tom Lane")
		return a

	case "redshift":
		var rsOpts *metadata.RedshiftCacheOptions
		if valkeyStore != nil {
			dbName := extractDatabaseName(cfg.BackendURL)
			rsOpts = &metadata.RedshiftCacheOptions{
				ValkeyStore: valkeyStore,
				DBName:      dbName,
				CacheTTL:    cfg.MetadataCacheTTL,
			}
			slog.Info("Redshift metadata caching enabled via Valkey",
				"database", dbName,
				"ttl", cfg.MetadataCacheTTL,
			)
		}
		rsCache, err := metadata.NewRedshiftCache(ctx, db, rsOpts)
		if err != nil {
			slog.Error("failed to create Redshift metadata cache", "error", err)
			os.Exit(1)
		}

		a, err := agent.NewRedshiftAgent(ctx, db, rsCache, cfg)
		if err != nil {
			slog.Warn("failed to create Redshift agent, analysis disabled", "error", err)
			return nil
		}
		slog.Info("Redshift analysis agent initialized", "persona", "Grant McAlister")
		return a

	default:
		slog.Error("unknown database type", "type", cfg.DatabaseType)
		os.Exit(1)
		return nil
	}
}

func initMasking(ctx context.Context, cfg *config.Config, db *sql.DB, metadataCache masking.MetadataCache, inferenceCache masking.InferredMaskingCache) *masking.Service {
	if !cfg.MaskingEnabled {
		slog.Info("masking disabled")
		return nil
	}

	// Extract database name from BackendURL for metadata cache keys
	dbName := extractDatabaseName(cfg.BackendURL)

	svc, err := masking.NewService(ctx, db, masking.ServiceConfig{
		Enabled:          true,
		ConfigPath:       cfg.MaskingConfigPath,
		Cache:            nil,            // Query rewrite cache: nil triggers default in-memory cache (caches by query fingerprint only, not database-aware)
		MetadataCache:    metadataCache,  // Cache table column info to avoid slow information_schema queries
		InferenceCache:   inferenceCache, // Cache LLM-inferred masking decisions
		DatabaseName:     dbName,         // Masking operates on single database extracted from BackendURL
		MetadataCacheTTL: cfg.MetadataCacheTTL,
		UnsafeMode:       cfg.MaskingUnsafeMode,
	}, cfg)
	if err != nil {
		slog.Warn("failed to create masking service, masking disabled", "error", err)
		return nil
	}

	return svc
}

// extractDatabaseName extracts the database name from a PostgreSQL connection URL.
// Checks both the URL path (e.g., /dbname) and query parameters (e.g., ?dbname=mydb).
// Path takes precedence if both are specified.
func extractDatabaseName(connURL string) string {
	u, err := url.Parse(connURL)
	if err != nil {
		slog.Debug("failed to parse connection URL", "error", err)
		return "unknown"
	}

	// First check path: "/dbname"
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName != "" {
		return dbName
	}

	// Check query parameter: ?dbname=mydb
	if queryDB := u.Query().Get("dbname"); queryDB != "" {
		return queryDB
	}

	// Default database if neither specified
	return "postgres"
}

// initAuth initializes the Keycloak JWT authenticator if enabled.
func initAuth(ctx context.Context, cfg *config.Config) proxy.Authenticator {
	if !cfg.AuthEnabled {
		slog.Info("JWT authentication disabled")
		return nil
	}

	keycloakAuth, err := auth.NewKeycloakAuth(auth.KeycloakConfig{
		DiscoveryURL:       cfg.OIDCDiscoveryURL,
		IssuerOverride:     cfg.OIDCIssuerOverride,
		Audiences:          cfg.OIDCAudiences,
		AllowedRoles:       cfg.OIDCAllowedRoles,
		CertPath:           cfg.OIDCCertPath,
		ClientID:           cfg.OIDCClientID,
		AllowHTTPDiscovery: cfg.OIDCAllowHTTPDiscovery,
	})
	if err != nil {
		slog.Error("failed to create Keycloak auth", "error", err)
		os.Exit(1)
	}

	if err := keycloakAuth.Initialize(ctx); err != nil {
		slog.Error("failed to initialize Keycloak auth", "error", err)
		os.Exit(1)
	}

	slog.Info("JWT authentication enabled",
		"discovery_url", cfg.OIDCDiscoveryURL,
		"audiences", cfg.OIDCAudiences,
		"allowed_roles", cfg.OIDCAllowedRoles,
		"allowed_databases", cfg.OIDCAllowedDatabases,
		"client_id", cfg.OIDCClientID,
		"role_claim", cfg.OIDCRoleClaim,
		"allowed_pg_roles", cfg.OIDCAllowedPGRoles,
	)

	return &keycloakAuthAdapter{auth: keycloakAuth}
}

// keycloakAuthAdapter adapts KeycloakAuth to the proxy.Authenticator interface.
type keycloakAuthAdapter struct {
	auth *auth.KeycloakAuth
}

func (a *keycloakAuthAdapter) ValidateToken(ctx context.Context, token string) (proxy.AuthSession, error) {
	session, err := a.auth.ValidateToken(ctx, token)
	if err != nil {
		return nil, err
	}
	return session, nil
}

// initTLS initializes TLS configuration for client connections if enabled.
func initTLS(cfg *config.Config) *tls.Config {
	if !cfg.TLSEnabled {
		slog.Info("TLS disabled for client connections")
		return nil
	}

	// Load certificate and private key
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertPath, cfg.TLSKeyPath)
	if err != nil {
		slog.Error("failed to load TLS certificate", "error", err)
		os.Exit(1)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12, // Require TLS 1.2 or higher
		CipherSuites: []uint16{
			// Recommended cipher suites (TLS 1.2)
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			// TLS 1.3 cipher suites are automatically included
		},
	}

	slog.Info("TLS enabled for client connections",
		"cert_path", cfg.TLSCertPath,
		"min_version", "TLS 1.2",
	)

	return tlsConfig
}

// initBackendTLS builds a *tls.Config for backend (RDS/PostgreSQL) connections.
// When PG_BACKEND_CA_PATH is set the CA bundle is loaded and certificate verification
// is performed. When unset, returns nil — the proxy falls back to its inline logic
// which honours sslmode from the connection string.
// initBackendTLS builds the TLS configurations for the backend and (if
// configured) shunt connections from their sslmode, host and the optional
// PG_BACKEND_CA_PATH bundle. Exits on an unreadable CA bundle or an unknown
// sslmode.
func initBackendTLS(cfg *config.Config, backendSSLMode, shuntSSLMode string) (backend, shunt *tls.Config) {
	var pool *x509.CertPool
	if cfg.BackendCAPath != "" {
		caPEM, err := os.ReadFile(cfg.BackendCAPath)
		if err != nil {
			slog.Error("failed to read PG_BACKEND_CA_PATH", "path", cfg.BackendCAPath, "error", err)
			os.Exit(1)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			slog.Error("PG_BACKEND_CA_PATH contains no valid PEM certificates", "path", cfg.BackendCAPath)
			os.Exit(1)
		}
		slog.Info("backend TLS CA bundle loaded", "path", cfg.BackendCAPath)
	}

	backend, err := buildBackendTLSConfig(backendSSLMode, backendHost(cfg.BackendURL), pool)
	if err != nil {
		slog.Error("invalid PG_BACKEND_URL TLS settings", "error", err)
		os.Exit(1)
	}
	if cfg.ShuntNodeURL != "" {
		shunt, err = buildBackendTLSConfig(shuntSSLMode, backendHost(cfg.ShuntNodeURL), pool)
		if err != nil {
			slog.Error("invalid SHUNT_NODE_URL TLS settings", "error", err)
			os.Exit(1)
		}
	}
	return backend, shunt
}

// initQueryFilter creates a query filter from config patterns.
// Aborts startup on any invalid pattern to prevent silent analysis bypass (IPT-007).
func initQueryFilter(cfg *config.Config) *proxy.QueryFilter {
	if len(cfg.QueryFilterPatterns) == 0 {
		return nil
	}

	queryFilter, err := proxy.NewQueryFilter(cfg.QueryFilterPatterns)
	if err != nil {
		slog.Error("invalid QUERY_FILTER_PATTERNS — aborting to prevent analysis bypass", "error", err)
		os.Exit(1)
	}
	return queryFilter
}

// runConfigGenerator runs the config generation mode
func runConfigGenerator(ctx context.Context, cfg *config.Config) {
	slog.Info("starting config generator mode",
		"schemas", cfg.ConfigGeneratorSchemas,
		"output_path", cfg.MaskingConfigPath,
		"allow_sample_data", cfg.ConfigGeneratorAllowSampleData,
	)

	if cfg.MaskingConfigPath == "" {
		slog.Error("MASKING_CONFIG_PATH must be set for config generator mode")
		os.Exit(1)
	}

	// Connect to database
	db := mustConnectDB(cfg)
	defer func() {
		if err := db.Close(); err != nil {
			slog.Warn("failed to close database connection", "error", err)
		}
	}()

	// Create generator
	generator, err := masking.NewGenerator(ctx, db, masking.GeneratorConfig{
		Schemas:         cfg.ConfigGeneratorSchemas,
		AllowSampleData: cfg.ConfigGeneratorAllowSampleData,
	}, cfg)
	if err != nil {
		slog.Error("failed to create config generator", "error", err)
		os.Exit(1)
	}
	defer func() {
		if cerr := generator.Close(); cerr != nil {
			slog.Warn("failed to close generator", "error", cerr)
		}
	}()

	// Generate config
	generatedConfig, err := generator.Generate(ctx)
	if err != nil {
		slog.Error("failed to generate config", "error", err)
		os.Exit(1)
	}

	// Write to file
	f, err := os.Create(cfg.MaskingConfigPath)
	if err != nil {
		slog.Error("failed to create output file", "error", err, "path", cfg.MaskingConfigPath)
		os.Exit(1)
	}
	defer func() {
		if err := f.Close(); err != nil {
			slog.Warn("failed to close output file", "error", err)
		}
	}()

	if err := masking.WriteConfigYAML(f, generatedConfig); err != nil {
		slog.Error("failed to write config", "error", err)
		os.Exit(1)
	}

	slog.Info("config generation complete",
		"tables", len(generatedConfig.Tables),
		"output_path", cfg.MaskingConfigPath,
	)
}

// parseBackendAddr extracts the host:port from a PostgreSQL connection URL.
func parseBackendAddr(url string) string {
	if url == "" {
		return ""
	}
	start := 0
	if idx := strings.Index(url, "@"); idx != -1 {
		start = idx + 1
	} else if idx := strings.Index(url, "://"); idx != -1 {
		start = idx + 3
	}
	end := len(url)
	if idx := strings.Index(url[start:], "/"); idx != -1 {
		end = start + idx
	}
	if idx := strings.Index(url[start:], "?"); idx != -1 && start+idx < end {
		end = start + idx
	}
	return url[start:end]
}

// parseCredentials extracts user, password, and database from a PostgreSQL connection URL.
// URL format: postgres://user:password@host:port/database?params
// Credentials are URL-decoded since they may contain percent-encoded special characters.
func parseCredentials(pgURL string) (user, password, database string) {
	if pgURL == "" {
		return "", "", ""
	}

	// Remove scheme prefix
	s := pgURL
	if _, after, found := strings.Cut(s, "://"); found {
		s = after
	}

	// Extract credentials (user:password@)
	if creds, rest, found := strings.Cut(s, "@"); found {
		s = rest

		if u, p, foundColon := strings.Cut(creds, ":"); foundColon {
			user = u
			password = p
		} else {
			user = creds
		}
	}

	// Extract database (after host:port/)
	if _, dbPart, found := strings.Cut(s, "/"); found {
		// Remove query params
		if db, _, foundQuery := strings.Cut(dbPart, "?"); foundQuery {
			database = db
		} else {
			database = dbPart
		}
	}

	// URL-decode credentials (they may contain percent-encoded special characters)
	// The config.fixPasswordEncoding function encodes them, so we must decode them here
	// before sending to the backend during authentication.
	if user != "" {
		if decoded, err := url.QueryUnescape(user); err == nil {
			user = decoded
		}
	}
	if password != "" {
		if decoded, err := url.QueryUnescape(password); err == nil {
			password = decoded
		}
	}
	if database != "" {
		if decoded, err := url.QueryUnescape(database); err == nil {
			database = decoded
		}
	}

	return user, password, database
}

// parseSSLMode extracts the sslmode parameter from a PostgreSQL connection URL.
// Returns the sslmode value or "disable" if not specified.
func parseSSLMode(url string) (string, error) {
	if url == "" {
		return "disable", nil
	}
	// Same parser as the REQUIRE_BACKEND_TLS check, so the mode validated at
	// startup is the mode used for connections.
	mode, err := config.SSLModeFromURL(url)
	if err != nil {
		return "", err
	}
	if mode == "" {
		return "disable", nil
	}
	return mode, nil
}

// mustParseSSLMode is parseSSLMode for startup: an invalid value exits.
func mustParseSSLMode(url, envVar string) string {
	mode, err := parseSSLMode(url)
	if err != nil {
		slog.Error("invalid sslmode", "variable", envVar, "error", err)
		os.Exit(1)
	}
	return mode
}

// startHealthCheckServer starts an HTTP server for load balancer health checks.
// Returns /health (liveness) and /ready (readiness) endpoints.
func startHealthCheckServer(cfg *config.Config, db *sql.DB) *http.Server {
	mux := http.NewServeMux()

	// Liveness probe - returns 200 if the process is running
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("OK")); err != nil {
			slog.Warn("failed to write health response", "error", err)
		}
	})

	// Readiness probe - returns 200 if database connection is healthy
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		if err := db.PingContext(ctx); err != nil {
			slog.Warn("health check failed", "error", err)
			http.Error(w, "Database unavailable", http.StatusServiceUnavailable)
			return
		}

		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("OK")); err != nil {
			slog.Warn("failed to write ready response", "error", err)
		}
	})

	server := &http.Server{
		Addr:         cfg.HealthCheckAddr,
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		slog.Info("starting health check server", "addr", cfg.HealthCheckAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("health check server error", "error", err)
		}
	}()

	return server
}

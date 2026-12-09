package masking

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"
)

// Generator generates masking configuration by analyzing database tables and views
type Generator struct {
	db      *sql.DB
	llm     agent.Converser
	schemas []string // nil means all schemas
}

// GeneratorConfig holds configuration for the generator
type GeneratorConfig struct {
	Schemas []string // schemas to scan, nil/empty = all user schemas
}

// NewGenerator creates a new config generator
func NewGenerator(ctx context.Context, db *sql.DB, cfg GeneratorConfig, proxyCfg *config.Config) (*Generator, error) {
	client, err := agent.NewPortkeyClient(proxyCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create LLM client: %w", err)
	}

	return &Generator{
		db:      db,
		llm:     client,
		schemas: cfg.Schemas,
	}, nil
}

// TableInfo holds table metadata for analysis
type TableInfo struct {
	Schema  string
	Name    string
	IsView  bool
	Columns []ColumnInfo
	Sample  map[string]any // sample row data, nil if table is empty
}

// ColumnInfo holds column metadata
type ColumnInfo struct {
	Name     string
	DataType string
	Nullable bool
}

// GeneratedConfig is the output of the generator
type GeneratedConfig struct {
	Tables            []GeneratedTableConfig `yaml:"tables"`
	InferencePatterns []InferencePattern     `yaml:"inference_patterns"`
	Settings          MaskingSettings        `yaml:"settings"`
}

// GeneratedTableConfig is a table config with review comments
type GeneratedTableConfig struct {
	Schema   string                  `yaml:"schema"`
	Name     string                  `yaml:"name"`
	IsView   bool                    `yaml:"is_view,omitempty"`
	Columns  []GeneratedColumnConfig `yaml:"columns"`
	Comments []string                `yaml:"-"` // comments for YAML output
}

// GeneratedColumnConfig is a column config with confidence info
type GeneratedColumnConfig struct {
	Name       string         `yaml:"name"`
	Sensitive  bool           `yaml:"sensitive"`
	MaskType   MaskType       `yaml:"mask_type,omitempty"`
	Params     map[string]any `yaml:"params,omitempty"`
	Confidence string         `yaml:"-"` // high, medium, low
	Comment    string         `yaml:"-"` // review comment
}

// Generate scans the database and generates masking configuration
func (g *Generator) Generate(ctx context.Context) (*GeneratedConfig, error) {
	// Get all tables to scan
	tables, err := g.getTables(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get tables: %w", err)
	}

	slog.Info("starting config generation", "tables", len(tables))

	config := &GeneratedConfig{
		Tables:            make([]GeneratedTableConfig, 0, len(tables)),
		InferencePatterns: defaultInferencePatterns(),
		Settings: MaskingSettings{
			UnknownTableBehavior: "llm_inference",
		},
	}

	// Process each table/view
	for i, table := range tables {
		objectType := "table"
		if table.IsView {
			objectType = "view"
		}
		slog.Info("analyzing "+objectType,
			"progress", fmt.Sprintf("%d/%d", i+1, len(tables)),
			"schema", table.Schema,
			"name", table.Name,
		)

		tableConfig, err := g.analyzeTable(ctx, table)
		if err != nil {
			slog.Warn("failed to analyze table, skipping",
				"schema", table.Schema,
				"table", table.Name,
				"error", err,
			)
			continue
		}

		config.Tables = append(config.Tables, *tableConfig)
	}

	slog.Info("config generation complete", "tables_processed", len(config.Tables))
	return config, nil
}

// getTables retrieves all tables and views to scan
func (g *Generator) getTables(ctx context.Context) ([]TableInfo, error) {
	query := `
		SELECT
			table_schema,
			table_name,
			table_type
		FROM information_schema.tables
		WHERE table_type IN ('BASE TABLE', 'VIEW')
		  AND table_schema NOT IN ('pg_catalog', 'information_schema')
	`
	args := []any{}

	// Filter by schemas if specified
	if len(g.schemas) > 0 {
		placeholders := make([]string, len(g.schemas))
		for i, s := range g.schemas {
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, s)
		}
		query += fmt.Sprintf(" AND table_schema IN (%s)", strings.Join(placeholders, ", "))
	}

	query += " ORDER BY table_schema, table_name"

	rows, err := g.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var tables []TableInfo
	for rows.Next() {
		var t TableInfo
		var tableType string
		if err := rows.Scan(&t.Schema, &t.Name, &tableType); err != nil {
			return nil, err
		}
		t.IsView = tableType == "VIEW"

		// Get columns for this table/view
		cols, err := g.getColumns(ctx, t.Schema, t.Name)
		if err != nil {
			return nil, fmt.Errorf("failed to get columns for %s.%s: %w", t.Schema, t.Name, err)
		}
		t.Columns = cols

		// Get sample row
		sample, err := g.getSampleRow(ctx, t.Schema, t.Name)
		if err != nil {
			slog.Warn("failed to get sample row", "table", t.Name, "error", err)
		}
		t.Sample = sample

		tables = append(tables, t)
	}

	return tables, rows.Err()
}

// getColumns retrieves column metadata for a table
func (g *Generator) getColumns(ctx context.Context, schema, table string) ([]ColumnInfo, error) {
	query := `
		SELECT
			column_name,
			data_type,
			is_nullable = 'YES'
		FROM information_schema.columns
		WHERE table_schema = $1 AND table_name = $2
		ORDER BY ordinal_position
	`

	rows, err := g.db.QueryContext(ctx, query, schema, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var cols []ColumnInfo
	for rows.Next() {
		var c ColumnInfo
		if err := rows.Scan(&c.Name, &c.DataType, &c.Nullable); err != nil {
			return nil, err
		}
		cols = append(cols, c)
	}

	return cols, rows.Err()
}

// sampleRowQuery builds the query that reads one sample row. Schema and
// table names come from the catalog and may contain any character, so both
// are always quoted with embedded quotes doubled.
func sampleRowQuery(schema, table string) string {
	return "SELECT * FROM " + quoteIdentifierAlways(schema) + "." + quoteIdentifierAlways(table) + " LIMIT 1"
}

// getSampleRow retrieves a single row from the table
func (g *Generator) getSampleRow(ctx context.Context, schema, table string) (map[string]any, error) {
	query := sampleRowQuery(schema, table)

	rows, err := g.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	if !rows.Next() {
		return nil, nil // empty table
	}

	// Create slice of interface{} to scan into
	values := make([]any, len(cols))
	valuePtrs := make([]any, len(cols))
	for i := range values {
		valuePtrs[i] = &values[i]
	}

	if err := rows.Scan(valuePtrs...); err != nil {
		return nil, err
	}

	// Convert to map
	result := make(map[string]any)
	for i, col := range cols {
		result[col] = values[i]
	}

	return result, nil
}

// analyzeTable sends table info to LLM for sensitivity analysis
func (g *Generator) analyzeTable(ctx context.Context, table TableInfo) (*GeneratedTableConfig, error) {
	systemPrompt := "You are a data privacy expert. Analyze database tables and identify sensitive columns that contain PII or confidential data. Always respond with valid JSON."
	userPrompt := g.buildAnalysisPrompt(table)

	messages := []agent.ConversationMessage{
		agent.GetUserTextMessage(userPrompt),
	}

	response, err := g.llm.Converse(ctx, systemPrompt, messages, nil)
	if err != nil {
		return nil, fmt.Errorf("LLM analysis failed: %w", err)
	}

	return g.parseAnalysisResponse(table, response.TextContent)
}

// buildAnalysisPrompt creates the prompt for LLM analysis
func (g *Generator) buildAnalysisPrompt(table TableInfo) string {
	var sb strings.Builder

	objectType := "table"
	if table.IsView {
		objectType = "view"
	}

	fmt.Fprintf(&sb, "Analyze this database %s and identify which columns contain sensitive/PII data that should be masked.\n\n", objectType)
	// Capitalize first letter of objectType ("table" -> "Table", "view" -> "View")
	capitalizedType := strings.ToUpper(objectType[:1]) + objectType[1:]
	fmt.Fprintf(&sb, "%s: %s.%s\n\n", capitalizedType, table.Schema, table.Name)

	sb.WriteString("Columns:\n")
	for _, col := range table.Columns {
		nullable := ""
		if col.Nullable {
			nullable = " (nullable)"
		}
		fmt.Fprintf(&sb, "  - %s: %s%s\n", col.Name, col.DataType, nullable)
	}

	if table.Sample != nil {
		sb.WriteString("\nSample row:\n")
		for _, col := range table.Columns {
			val := table.Sample[col.Name]
			fmt.Fprintf(&sb, "  - %s: %v\n", col.Name, formatSampleValue(val))
		}
	} else {
		sb.WriteString("\n(Table is empty - no sample data available)\n")
	}

	sb.WriteString(`
For each column, determine:
1. Is it sensitive? (contains PII, credentials, financial data, etc.)
2. If sensitive, what mask type should be used?
   - "full": Replace entirely with ***
   - "email": Format-preserving email mask (j***@e***.com)
   - "phone": Show only last N digits
   - "last_n_chars": Show only last N characters
   - "first_n_chars": Show only first N characters
   - "hash": Replace with truncated hash
3. Confidence level: high, medium, or low

Respond with JSON in this exact format:
{
  "columns": [
    {
      "name": "column_name",
      "sensitive": true,
      "mask_type": "email",
      "params": {},
      "confidence": "high",
      "reason": "Contains email addresses"
    }
  ],
  "table_comment": "Optional comment about the table"
}

Only include mask_type and params for sensitive columns.
For last_n_chars/first_n_chars, include params: {"n": 4}
For phone, include params: {"show_last": 4}
`)

	return sb.String()
}

// formatSampleValue formats a sample value for display
func formatSampleValue(v any) string {
	if v == nil {
		return "NULL"
	}

	switch val := v.(type) {
	case []byte:
		s := string(val)
		if len(s) > 100 {
			return s[:100] + "..."
		}
		return s
	case string:
		if len(val) > 100 {
			return val[:100] + "..."
		}
		return val
	default:
		return fmt.Sprintf("%v", v)
	}
}

// LLMColumnAnalysis represents the LLM response for a column
type LLMColumnAnalysis struct {
	Name       string         `json:"name"`
	Sensitive  bool           `json:"sensitive"`
	MaskType   string         `json:"mask_type,omitempty"`
	Params     map[string]any `json:"params,omitempty"`
	Confidence string         `json:"confidence"`
	Reason     string         `json:"reason,omitempty"`
}

// LLMTableAnalysis represents the full LLM response
type LLMTableAnalysis struct {
	Columns      []LLMColumnAnalysis `json:"columns"`
	TableComment string              `json:"table_comment,omitempty"`
}

// parseAnalysisResponse parses the LLM response into config
func (g *Generator) parseAnalysisResponse(table TableInfo, response string) (*GeneratedTableConfig, error) {
	// Extract JSON from response (LLM might include extra text)
	jsonStart := strings.Index(response, "{")
	jsonEnd := strings.LastIndex(response, "}") + 1
	if jsonStart == -1 || jsonEnd <= jsonStart {
		return nil, fmt.Errorf("no JSON found in response")
	}
	jsonStr := response[jsonStart:jsonEnd]

	var analysis LLMTableAnalysis
	if err := json.Unmarshal([]byte(jsonStr), &analysis); err != nil {
		return nil, fmt.Errorf("failed to parse LLM response: %w", err)
	}

	// Build table config
	config := &GeneratedTableConfig{
		Schema:  table.Schema,
		Name:    table.Name,
		IsView:  table.IsView,
		Columns: make([]GeneratedColumnConfig, 0, len(table.Columns)),
	}

	if analysis.TableComment != "" {
		config.Comments = append(config.Comments, singleLine(analysis.TableComment, 200))
	}

	if table.Sample == nil {
		config.Comments = append(config.Comments, "REVIEW - No sample data available, analysis based on schema only")
	}

	// Create a map for quick lookup
	analysisMap := make(map[string]LLMColumnAnalysis)
	for _, col := range analysis.Columns {
		analysisMap[col.Name] = col
	}

	// Process each column from the table
	for _, col := range table.Columns {
		colConfig := GeneratedColumnConfig{
			Name:      col.Name,
			Sensitive: false,
		}

		if a, ok := analysisMap[col.Name]; ok {
			colConfig.Sensitive = a.Sensitive
			colConfig.Confidence = a.Confidence
			if a.Sensitive {
				// The mask type and its parameters are LLM output: an unknown
				// type becomes a full mask and the reveal count is clamped.
				colConfig.MaskType = MaskType(a.MaskType)
				if !knownMaskTypes[colConfig.MaskType] {
					colConfig.MaskType = MaskFull
				}
				colConfig.Params = SanitizeMaskParams(colConfig.MaskType, a.Params)
			}
			if a.Confidence != "high" && a.Sensitive {
				colConfig.Comment = singleLine(fmt.Sprintf("%s CONFIDENCE - %s", strings.ToUpper(a.Confidence), a.Reason), 200)
			}
		}

		config.Columns = append(config.Columns, colConfig)
	}

	return config, nil
}

// defaultInferencePatterns returns the default inference patterns
func defaultInferencePatterns() []InferencePattern {
	return []InferencePattern{
		{Pattern: `(?i)(email|e_mail|email_address|mail)$`, LikelyMask: "email", Confidence: "high"},
		{Pattern: `(?i)(phone|mobile|cell|telephone|tel)(_?num(ber)?)?$`, LikelyMask: "phone", Params: map[string]any{"show_last": 4}, Confidence: "high"},
		{Pattern: `(?i)(first_?name|fname|given_?name|forename)$`, LikelyMask: "full", Confidence: "high"},
		{Pattern: `(?i)(last_?name|surname|family_?name|lname)$`, LikelyMask: "last_n_chars", Params: map[string]any{"n": 3}, Confidence: "high"},
		{Pattern: `(?i)(ssn|social_?security|national_?id|tax_?id)`, LikelyMask: "last_n_chars", Params: map[string]any{"n": 4}, Confidence: "high"},
		{Pattern: `(?i)(credit_?card|card_?num|cc_?num|pan)`, LikelyMask: "last_n_chars", Params: map[string]any{"n": 4}, Confidence: "high"},
		{Pattern: `(?i)(address|street|addr)(_?line)?[_]?[12]?$`, LikelyMask: "full", Confidence: "medium"},
		{Pattern: `(?i)(dob|date_?of_?birth|birth_?date|birthday)$`, LikelyMask: "full", Confidence: "medium"},
		{Pattern: `(?i)(password|passwd|pwd|secret|token|api_?key)`, LikelyMask: "full", Confidence: "critical"},
		{Pattern: `(?i)(ip_?addr(ess)?|remote_?addr|client_?ip)`, LikelyMask: "full", Confidence: "medium"},
	}
}

// Close releases resources
func (g *Generator) Close() error {
	return nil
}

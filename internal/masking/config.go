// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"fmt"
	"log/slog"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// MaskType defines the type of masking to apply
type MaskType string

const (
	// MaskFull replaces the entire value with '***'
	MaskFull MaskType = "full"

	// MaskLastNChars shows only the last N characters: "Smith" → "***ith"
	MaskLastNChars MaskType = "last_n_chars"

	// MaskFirstNChars shows only the first N characters: "Smith" → "Smi***"
	MaskFirstNChars MaskType = "first_n_chars"

	// MaskEmail format-preserving email: "john@example.com" → "j***@e***.com"
	MaskEmail MaskType = "email"

	// MaskPhone shows only last N digits: "+1234567890" → "*******7890"
	MaskPhone MaskType = "phone"

	// MaskHash replaces with a hash (for consistency across queries)
	MaskHash MaskType = "hash"
)

// TableConfig defines masking configuration for a specific table
type TableConfig struct {
	Schema  string         `yaml:"schema"`
	Name    string         `yaml:"name"`
	Columns []ColumnConfig `yaml:"columns"`
}

// ColumnConfig defines masking for a single column
type ColumnConfig struct {
	Name      string         `yaml:"name"`
	Sensitive bool           `yaml:"sensitive"`
	MaskType  MaskType       `yaml:"mask_type,omitempty"`
	Params    map[string]any `yaml:"params,omitempty"`
}

// InferencePattern guides LLM inference for unknown tables
type InferencePattern struct {
	Pattern    string         `yaml:"pattern"`
	LikelyMask MaskType       `yaml:"likely_mask"`
	Params     map[string]any `yaml:"params,omitempty"`
	Confidence string         `yaml:"confidence"` // high, medium, low, critical

	// compiled regex
	re *regexp.Regexp
}

// MaskingSettings controls masking behavior
type MaskingSettings struct {
	// UnknownTableBehavior: llm_inference, block, passthrough
	UnknownTableBehavior string `yaml:"unknown_table_behavior"`

	// UnsafeMode decides what happens to a query the masker cannot prove
	// safe: "allow" (default) logs it at WARN and forwards it, "refuse"
	// rejects it. ServiceConfig.UnsafeMode overrides this when set.
	UnsafeMode string `yaml:"unsafe_mode,omitempty"`
}

// MaskingConfig is the user-defined masking configuration (v2 - table-centric)
type MaskingConfig struct {
	Tables            []TableConfig      `yaml:"tables"`
	InferencePatterns []InferencePattern `yaml:"inference_patterns"`
	Settings          MaskingSettings    `yaml:"settings"`
}

// LoadMaskingConfig loads masking configuration from a YAML file
func LoadMaskingConfig(path string) (*MaskingConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read masking config: %w", err)
	}

	var cfg MaskingConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse masking config: %w", err)
	}

	// Set defaults
	if cfg.Settings.UnknownTableBehavior == "" {
		cfg.Settings.UnknownTableBehavior = "llm_inference"
	}

	// Compile inference patterns
	for i := range cfg.InferencePatterns {
		re, err := regexp.Compile(cfg.InferencePatterns[i].Pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid inference pattern %q: %w", cfg.InferencePatterns[i].Pattern, err)
		}
		cfg.InferencePatterns[i].re = re
	}

	// Validate
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// validate checks the configuration for errors
func (c *MaskingConfig) validate() error {
	// Check for duplicate tables
	seen := make(map[string]bool)
	for _, t := range c.Tables {
		key := t.Schema + "." + t.Name
		if t.Schema == "" {
			key = "public." + t.Name
		}
		if seen[key] {
			return fmt.Errorf("duplicate table definition: %s", key)
		}
		seen[key] = true

		// Check for duplicate columns within table
		colSeen := make(map[string]bool)
		for _, col := range t.Columns {
			if colSeen[col.Name] {
				return fmt.Errorf("duplicate column %q in table %s", col.Name, key)
			}
			colSeen[col.Name] = true

			// Sensitive columns must have a mask type
			if col.Sensitive && col.MaskType == "" {
				return fmt.Errorf("column %s.%s is marked sensitive but has no mask_type", key, col.Name)
			}

			// An out-of-range reveal parameter is clamped when the mask is
			// generated. It is not rejected here: a config error disables
			// masking entirely, which is worse than a clamped mask.
			if problem := invalidRevealParam(col.MaskType, col.Params); problem != "" {
				slog.Warn("masking param out of range, it will be clamped",
					"table", key, "column", col.Name, "mask_type", col.MaskType, "problem", problem)
			}
		}
	}

	for _, p := range c.InferencePatterns {
		if problem := invalidRevealParam(p.LikelyMask, p.Params); problem != "" {
			slog.Warn("masking inference pattern param out of range, it will be clamped",
				"pattern", p.Pattern, "mask_type", p.LikelyMask, "problem", problem)
		}
	}

	// Validate unknown table behavior
	switch c.Settings.UnknownTableBehavior {
	case "llm_inference", "block", "passthrough":
		// valid
	default:
		return fmt.Errorf("invalid unknown_table_behavior: %s (must be llm_inference, block, or passthrough)", c.Settings.UnknownTableBehavior)
	}

	return nil
}

// DefaultMaskingConfig returns a sensible default configuration
func DefaultMaskingConfig() *MaskingConfig {
	cfg := &MaskingConfig{
		Tables: []TableConfig{}, // No tables defined by default
		InferencePatterns: []InferencePattern{
			{
				Pattern:    `(?i)(email|e_mail|email_address|mail)$`,
				LikelyMask: MaskEmail,
				Confidence: "high",
			},
			{
				Pattern:    `(?i)(phone|mobile|cell|telephone|tel)(_?num(ber)?)?$`,
				LikelyMask: MaskPhone,
				Params:     map[string]any{"show_last": 4},
				Confidence: "high",
			},
			{
				Pattern:    `(?i)(first_?name|fname|given_?name|forename)$`,
				LikelyMask: MaskFull,
				Confidence: "high",
			},
			{
				Pattern:    `(?i)(last_?name|surname|family_?name|lname)$`,
				LikelyMask: MaskLastNChars,
				Params:     map[string]any{"n": 3},
				Confidence: "high",
			},
			{
				Pattern:    `(?i)(ssn|social_?security|national_?id|tax_?id)`,
				LikelyMask: MaskLastNChars,
				Params:     map[string]any{"n": 4},
				Confidence: "high",
			},
			{
				Pattern:    `(?i)(credit_?card|card_?num|cc_?num|pan)`,
				LikelyMask: MaskLastNChars,
				Params:     map[string]any{"n": 4},
				Confidence: "high",
			},
			{
				Pattern:    `(?i)(address|street|addr)(_?line)?[_]?[12]?$`,
				LikelyMask: MaskFull,
				Confidence: "medium",
			},
			{
				Pattern:    `(?i)(dob|date_?of_?birth|birth_?date|birthday)$`,
				LikelyMask: MaskFull,
				Confidence: "medium",
			},
			{
				Pattern:    `(?i)(password|passwd|pwd|secret|token|api_?key)`,
				LikelyMask: MaskFull,
				Confidence: "critical",
			},
			{
				Pattern:    `(?i)(ip_?addr(ess)?|remote_?addr)`,
				LikelyMask: MaskFull,
				Confidence: "medium",
			},
		},
		Settings: MaskingSettings{
			UnknownTableBehavior: "llm_inference",
		},
	}

	// Compile patterns. A pattern that does not compile keeps a nil re and is
	// skipped by MatchInferencePattern.
	for i := range cfg.InferencePatterns {
		re, err := regexp.Compile(cfg.InferencePatterns[i].Pattern)
		if err != nil {
			slog.Error("default masking inference pattern does not compile", "pattern", cfg.InferencePatterns[i].Pattern, "error", err)
			continue
		}
		cfg.InferencePatterns[i].re = re
	}

	return cfg
}

// GetTableConfig returns the configuration for a specific table, or nil if not found
func (c *MaskingConfig) GetTableConfig(schema, table string) *TableConfig {
	if schema == "" {
		schema = "public"
	}
	for i := range c.Tables {
		tSchema := c.Tables[i].Schema
		if tSchema == "" {
			tSchema = "public"
		}
		if tSchema == schema && c.Tables[i].Name == table {
			return &c.Tables[i]
		}
	}
	return nil
}

// GetColumnConfig returns the column config for a specific column, or nil if not found
func (t *TableConfig) GetColumnConfig(columnName string) *ColumnConfig {
	for i := range t.Columns {
		if t.Columns[i].Name == columnName {
			return &t.Columns[i]
		}
	}
	return nil
}

// MatchInferencePattern finds the first inference pattern matching a column name
func (c *MaskingConfig) MatchInferencePattern(columnName string) *InferencePattern {
	for i := range c.InferencePatterns {
		if c.InferencePatterns[i].re != nil && c.InferencePatterns[i].re.MatchString(columnName) {
			return &c.InferencePatterns[i]
		}
	}
	return nil
}

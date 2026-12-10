package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

// loadEnvFile loads settings from an environment file, if one applies, and
// returns its path ("" when none was loaded). Variables already set in the
// process environment always win over the file.
//
//   - PGPROXY_ENV_FILE set: that file is loaded; a missing or unreadable file
//     is a startup error, since it was asked for explicitly.
//   - TEST_MODE=true: .env.test is loaded if it exists (the BDD harness).
//   - APP_ENV or ENVIRONMENT is "production" or "prod" (any case): nothing is
//     loaded, so a stray .env in the working directory cannot change a
//     production proxy's configuration.
//   - Otherwise (local development): .env is loaded if it exists.
func loadEnvFile() (string, error) {
	if path := strings.TrimSpace(os.Getenv("PGPROXY_ENV_FILE")); path != "" {
		if err := godotenv.Load(path); err != nil {
			return "", fmt.Errorf("PGPROXY_ENV_FILE=%s: %w", path, err)
		}
		return path, nil
	}

	name := ".env"
	if os.Getenv("TEST_MODE") == "true" {
		name = ".env.test"
	} else if isProductionEnv() {
		return "", nil
	}

	if err := godotenv.Load(name); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return name, nil
}

// isProductionEnv reports whether APP_ENV or ENVIRONMENT names production.
func isProductionEnv() bool {
	for _, key := range []string{"APP_ENV", "ENVIRONMENT"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
		case "production", "prod":
			return true
		}
	}
	return false
}

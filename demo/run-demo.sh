#!/bin/bash
# Demo runner script for PGProxy
# Usage: ./demo/run-demo.sh [1|2|3|4]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

show_help() {
    echo "PGProxy Demo Runner"
    echo ""
    echo "Usage: ./demo/run-demo.sh [OPTION]"
    echo ""
    echo "Options:"
    echo "  1       Run Demo 1: Shunt Mode (passthrough)"
    echo "  2       Run Demo 2: Config-Based Masking"
    echo "  3       Run Demo 3: LLM-Assisted Masking (requires AWS creds)"
    echo "  4       Run Demo 4: Config Generator (requires AWS creds)"
    echo "  psql    Open psql through proxy (port 5432)"
    echo "  direct  Open psql direct to postgres (port 5433)"
    echo "  help    Show this help"
    echo ""
    echo "Before running demos, ensure containers are up:"
    echo "  docker-compose up -d"
    echo ""
}

check_containers() {
    if ! docker-compose ps | grep -q "pgproxy-fast.*Up"; then
        echo -e "${RED}Error: Containers not running. Start with: docker-compose up -d${NC}"
        exit 1
    fi
}

check_binary() {
    if [ ! -f "$PROJECT_ROOT/pgproxy" ]; then
        echo -e "${YELLOW}Building pgproxy binary...${NC}"
        go build -o pgproxy ./cmd/pgproxy
    fi
}

run_demo() {
    local demo_num=$1
    local demo_dir="demo/${demo_num}"
    local env_file="${demo_dir}/.env"

    if [ ! -f "$env_file" ]; then
        echo -e "${RED}Error: $env_file not found${NC}"
        exit 1
    fi

    echo -e "${GREEN}Loading config from $env_file${NC}"
    set -a
    source "$env_file"
    set +a

    echo -e "${BLUE}Starting PGProxy...${NC}"
    echo -e "${YELLOW}Press Ctrl+C to stop${NC}"
    echo ""

    ./pgproxy
}

case "${1:-help}" in
    1|1-shunt)
        check_containers
        check_binary
        echo -e "${GREEN}=== Demo 1: Shunt Mode ===${NC}"
        echo "Proxy passes queries through unchanged"
        echo ""
        run_demo "1-shunt"
        ;;
    2|2-masking)
        check_containers
        check_binary
        echo -e "${GREEN}=== Demo 2: Config-Based Masking ===${NC}"
        echo "Sensitive data masked based on YAML config"
        echo ""
        run_demo "2-masking"
        ;;
    3|3-llm)
        check_containers
        check_binary
        if [ -z "$AWS_ACCESS_KEY_ID" ]; then
            echo -e "${RED}Error: AWS credentials not set${NC}"
            echo "Export AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN first"
            exit 1
        fi
        echo -e "${GREEN}=== Demo 3: LLM-Assisted Masking ===${NC}"
        echo "Unknown tables trigger Bedrock LLM analysis"
        echo ""
        run_demo "3-llm"
        ;;
    4|4-config-gen)
        check_containers
        check_binary
        if [ -z "$AWS_ACCESS_KEY_ID" ]; then
            echo -e "${RED}Error: AWS credentials not set${NC}"
            echo "Export AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN first"
            exit 1
        fi
        echo -e "${GREEN}=== Demo 4: Config Generator ===${NC}"
        echo "Auto-generate masking config from database schema"
        echo ""
        run_demo "4-config-gen"
        ;;
    psql|proxy)
        check_containers
        echo -e "${GREEN}Connecting through proxy (port 5432)...${NC}"
        PGPASSWORD=testpass psql -h localhost -p 5432 -U testuser -d testdb
        ;;
    direct|raw)
        check_containers
        echo -e "${GREEN}Connecting direct to postgres (port 5433)...${NC}"
        PGPASSWORD=testpass psql -h localhost -p 5433 -U testuser -d testdb
        ;;
    help|--help|-h|*)
        show_help
        ;;
esac

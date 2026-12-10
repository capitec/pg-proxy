package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"pgproxy/internal/config"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

// PortkeyClient implements Converser via Portkey's HTTP gateway using the
// OpenAI Chat Completions wire format.
type PortkeyClient struct {
	endpoint string // full URL: baseURL + /v1/chat/completions
	modelID  string
	headers  map[string]string
	http     *http.Client
}

// createHeaders builds the HTTP headers for every Portkey request.
// metadata is serialised as JSON and forwarded in x-portkey-metadata.
func createHeaders(apiKey, virtualKey string, metadata map[string]any) map[string]string {
	h := map[string]string{
		"Content-Type": "application/json",
	}
	if apiKey != "" {
		h["x-portkey-api-key"] = apiKey
	}
	if virtualKey != "" {
		h["x-portkey-virtual-key"] = virtualKey
	}
	if len(metadata) > 0 {
		if b, err := json.Marshal(metadata); err != nil {
			slog.Warn("portkey: metadata header not sent", "error", err)
		} else {
			h["x-portkey-metadata"] = string(b)
		}
	}
	return h
}

// NewPortkeyClient creates a PortkeyClient from config.
// createHeaders is called with metadata={"_user": cfg.PortkeyUser} so that
// header is present on every request.
func NewPortkeyClient(cfg *config.Config) (*PortkeyClient, error) {
	if cfg.PortkeyBaseURL == "" {
		return nil, fmt.Errorf("PORTKEY_BASE_URL is required")
	}
	if err := checkPortkeyURL(cfg.PortkeyBaseURL, cfg.PortkeyAllowHTTP); err != nil {
		return nil, err
	}

	headers := createHeaders(
		cfg.PortkeyAPIKey,
		cfg.PortkeyVirtualKey,
		map[string]any{"_user": cfg.PortkeyUser},
	)

	endpoint := strings.TrimRight(cfg.PortkeyBaseURL, "/") + "/v1/chat/completions"

	httpClient, err := newHTTPClient(cfg.PortkeyCACertPath)
	if err != nil {
		return nil, fmt.Errorf("portkey: build HTTP client: %w", err)
	}

	slog.Info("Portkey client initialised",
		"endpoint", endpoint,
		"model_id", cfg.PortkeyModelID,
		"has_api_key", cfg.PortkeyAPIKey != "",
		"has_virtual_key", cfg.PortkeyVirtualKey != "",
		"custom_ca_cert", cfg.PortkeyCACertPath != "",
	)

	return &PortkeyClient{
		endpoint: endpoint,
		modelID:  cfg.PortkeyModelID,
		headers:  headers,
		http:     httpClient,
	}, nil
}

// newHTTPClient returns an *http.Client with a 120-second timeout.
// When caCertPath is non-empty, the system CA pool is extended with the PEM
// file at that path so the client can verify TLS certificates signed by a
// private/internal CA.
func newHTTPClient(caCertPath string) (*http.Client, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("http.DefaultTransport is %T, not *http.Transport", http.DefaultTransport)
	}
	transport := base.Clone()

	if caCertPath != "" {
		pemData, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %q: %w", caCertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertPath)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}

	return &http.Client{
		Timeout:   120 * time.Second,
		Transport: transport,
		// Never follow a redirect: it would re-send the API key headers and
		// the prompt to wherever the gateway (or anything in between)
		// points. A redirect is returned as an error instead.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errPortkeyRedirect
		},
	}, nil
}

var errPortkeyRedirect = errors.New("portkey: redirect refused")

// checkPortkeyURL requires an absolute https URL, or http when allowHTTP is
// set (PORTKEY_ALLOW_HTTP, for local development).
func checkPortkeyURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid PORTKEY_BASE_URL: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid PORTKEY_BASE_URL: no host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if allowHTTP {
			slog.Warn("PORTKEY_BASE_URL uses plain http (PORTKEY_ALLOW_HTTP=true): the API key and prompts are sent unencrypted")
			return nil
		}
		return fmt.Errorf("PORTKEY_BASE_URL must use https (set PORTKEY_ALLOW_HTTP=true to allow http for development)")
	default:
		return fmt.Errorf("invalid PORTKEY_BASE_URL scheme %q (must be https)", u.Scheme)
	}
}

// maxErrorBody bounds how much of a gateway error body is logged or
// wrapped into an error. Error bodies can echo the request, prompt included.
const maxErrorBody = 2 << 10

func truncateBody(b []byte) string {
	if len(b) <= maxErrorBody {
		return string(b)
	}
	cut := maxErrorBody
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return string(b[:cut]) + fmt.Sprintf("...[truncated %d bytes]", len(b)-cut)
}

// ── OpenAI Chat Completions wire types ───────────────────────────────────────

type openAIRequest struct {
	Model       string          `json:"model"`
	Messages    []openAIMessage `json:"messages"`
	Tools       []openAITool    `json:"tools,omitempty"`
	MaxTokens   int             `json:"max_tokens"`
	Temperature float32         `json:"temperature"`
}

type openAIMessage struct {
	Role       string           `json:"role"`
	Content    any              `json:"content,omitempty"` // string or nil
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"` // role=tool only
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"` // "function"
	Function openAIFunctionCall `json:"function"`
}

type openAIFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"` // JSON-encoded string
}

type openAITool struct {
	Type     string            `json:"type"` // "function"
	Function openAIFunctionDef `json:"function"`
}

type openAIFunctionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type openAIResponse struct {
	Choices []openAIChoice `json:"choices"`
	Error   *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error,omitempty"`
}

type openAIChoice struct {
	Message      openAIResponseMessage `json:"message"`
	FinishReason string                `json:"finish_reason"`
}

type openAIResponseMessage struct {
	Role      string           `json:"role"`
	Content   *string          `json:"content"`
	ToolCalls []openAIToolCall `json:"tool_calls,omitempty"`
}

// ── Converser implementation ──────────────────────────────────────────────────

// Converse sends a conversation to the Portkey gateway using the OpenAI Chat
// Completions format and returns the response.
func (pc *PortkeyClient) Converse(
	ctx context.Context,
	systemPrompt string,
	messages []ConversationMessage,
	tools []ToolDefinition,
) (*ConverseResponse, error) {

	oaiMessages, err := toOpenAIMessages(systemPrompt, messages)
	if err != nil {
		return nil, err
	}

	req := openAIRequest{
		Model:       pc.modelID,
		Messages:    oaiMessages,
		MaxTokens:   4096,
		Temperature: 0.0,
	}

	// Convert tool definitions
	for _, tool := range tools {
		props := make(map[string]any, len(tool.Parameters))
		for name, param := range tool.Parameters {
			propType := "string"
			switch param.Type {
			case "boolean":
				propType = "boolean"
			case "integer":
				propType = "integer"
			}
			props[name] = map[string]any{"type": propType, "description": param.Description}
		}
		schema := map[string]any{"type": "object", "properties": props}
		if len(tool.Required) > 0 {
			schema["required"] = tool.Required
		}
		req.Tools = append(req.Tools, openAITool{
			Type: "function",
			Function: openAIFunctionDef{
				Name:        tool.Name,
				Description: tool.Description,
				Parameters:  schema,
			},
		})
	}

	// Serialise and send
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("portkey: marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, pc.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("portkey: build request: %w", err)
	}
	for k, v := range pc.headers {
		httpReq.Header.Set(k, v)
	}

	httpResp, err := pc.http.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("portkey: request failed: %w", err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("portkey: read response: %w", err)
	}
	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("portkey: HTTP %d: %s", httpResp.StatusCode, truncateBody(respBody))
	}

	var ar openAIResponse
	if err := json.Unmarshal(respBody, &ar); err != nil {
		return nil, fmt.Errorf("portkey: parse response: %w", err)
	}
	if ar.Error != nil {
		return nil, fmt.Errorf("portkey: %s: %s", truncateBody([]byte(ar.Error.Type)), truncateBody([]byte(ar.Error.Message)))
	}
	if len(ar.Choices) == 0 {
		return nil, fmt.Errorf("portkey: empty choices in response")
	}

	choice := ar.Choices[0]
	result := &ConverseResponse{StopReason: choice.FinishReason}
	if choice.Message.Content != nil {
		result.TextContent = *choice.Message.Content
	}
	for _, tc := range choice.Message.ToolCalls {
		var input map[string]any
		if err := json.Unmarshal([]byte(tc.Function.Arguments), &input); err != nil {
			return nil, fmt.Errorf("portkey: parse tool args for %s: %w", tc.Function.Name, err)
		}
		result.ToolCalls = append(result.ToolCalls, ToolCall{
			ID:    tc.ID,
			Name:  tc.Function.Name,
			Input: input,
		})
	}
	return result, nil
}

// toOpenAIMessages converts a system prompt and ConversationMessages
// into the OpenAI Chat Completions messages array.
//
// Conversion rules:
//   - System prompt      → {"role":"system","content":"..."}
//   - Assistant text     → {"role":"assistant","content":"..."}
//   - Assistant tool use → {"role":"assistant","tool_calls":[...]}
//   - User text          → {"role":"user","content":"..."}
//   - User tool results  → one {"role":"tool","tool_call_id":"...","content":"..."} per result
func toOpenAIMessages(systemPrompt string, messages []ConversationMessage) ([]openAIMessage, error) {
	var result []openAIMessage

	if systemPrompt != "" {
		result = append(result, openAIMessage{Role: "system", Content: systemPrompt})
	}

	for _, msg := range messages {
		if msg.Role == types.ConversationRoleAssistant {
			var textContent string
			var toolCalls []openAIToolCall

			for _, block := range msg.Content {
				switch b := block.(type) {
				case *types.ContentBlockMemberText:
					textContent += b.Value
				case *types.ContentBlockMemberToolUse:
					args, err := json.Marshal(documentToMap(b.Value.Input))
					if err != nil {
						return nil, fmt.Errorf("portkey: marshal tool args: %w", err)
					}
					toolCalls = append(toolCalls, openAIToolCall{
						ID:   aws.ToString(b.Value.ToolUseId),
						Type: "function",
						Function: openAIFunctionCall{
							Name:      aws.ToString(b.Value.Name),
							Arguments: string(args),
						},
					})
				}
			}

			m := openAIMessage{Role: "assistant"}
			if textContent != "" {
				m.Content = textContent
			}
			m.ToolCalls = toolCalls
			result = append(result, m)

		} else {
			// User message: text blocks become user messages, tool result blocks
			// become role=tool messages (one per result).
			for _, block := range msg.Content {
				switch b := block.(type) {
				case *types.ContentBlockMemberText:
					result = append(result, openAIMessage{Role: "user", Content: b.Value})
				case *types.ContentBlockMemberToolResult:
					var sb strings.Builder
					for _, c := range b.Value.Content {
						if t, ok := c.(*types.ToolResultContentBlockMemberText); ok {
							sb.WriteString(t.Value)
						}
					}
					text := sb.String()
					result = append(result, openAIMessage{
						Role:       "tool",
						ToolCallID: aws.ToString(b.Value.ToolUseId),
						Content:    text,
					})
				}
			}
		}
	}

	return result, nil
}

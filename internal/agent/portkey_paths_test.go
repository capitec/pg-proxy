package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"pgproxy/internal/config"
)

func TestCheckPortkeyURL_Unparseable(t *testing.T) {
	if err := checkPortkeyURL("https://[::1", false); err == nil || !strings.Contains(err.Error(), "invalid PORTKEY_BASE_URL") {
		t.Errorf("err = %v", err)
	}
}

func TestTruncateBody(t *testing.T) {
	if got := truncateBody([]byte("short")); got != "short" {
		t.Errorf("short body changed: %q", got)
	}
	// A multi-byte rune straddling the limit is dropped whole, never split.
	body := strings.Repeat("a", maxErrorBody-1) + "é" + strings.Repeat("b", 10)
	got := truncateBody([]byte(body))
	if !utf8.ValidString(got) {
		t.Errorf("truncation split a rune")
	}
	if !strings.HasPrefix(got, strings.Repeat("a", maxErrorBody-1)+"...[truncated 12 bytes]") {
		t.Errorf("truncated = %q", got[maxErrorBody-5:])
	}
}

// An error object in a 200 response is an error, with its fields bounded.
func TestPortkeyClient_ErrorObjectInOKResponse(t *testing.T) {
	long := strings.Repeat("m", 10<<10)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"error": {"type": "invalid_request", "message": "` + long + `"}}`))
	}))
	defer gateway.Close()

	pc, err := NewPortkeyClient(&config.Config{PortkeyBaseURL: gateway.URL, PortkeyAllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pc.Converse(context.Background(), "sys", []ConversationMessage{GetUserTextMessage("hi")}, nil)
	if err == nil || !strings.Contains(err.Error(), "invalid_request") {
		t.Fatalf("err = %v", err)
	}
	if len(err.Error()) > maxErrorBody+200 {
		t.Errorf("error message is %d bytes, not bounded", len(err.Error()))
	}
}

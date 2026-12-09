package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"pgproxy/internal/config"
)

func TestCheckPortkeyURL(t *testing.T) {
	cases := []struct {
		url       string
		allowHTTP bool
		wantErr   bool
	}{
		{"https://gateway.example/", false, false},
		{"http://gateway.example/", false, true},
		{"http://localhost:8787", true, false},
		{"ftp://gateway.example/", true, true},
		{"gateway.example", false, true},
	}
	for _, c := range cases {
		err := checkPortkeyURL(c.url, c.allowHTTP)
		if (err != nil) != c.wantErr {
			t.Errorf("checkPortkeyURL(%q, %v) = %v, wantErr %v", c.url, c.allowHTTP, err, c.wantErr)
		}
	}
	if _, err := NewPortkeyClient(&config.Config{PortkeyBaseURL: "http://gateway.example"}); err == nil {
		t.Error("NewPortkeyClient accepted a plain-http URL without PORTKEY_ALLOW_HTTP")
	}
}

// A redirect must not be followed: it would re-send the API key and prompt.
func TestPortkeyClient_RefusesRedirect(t *testing.T) {
	var elsewhereHits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhereHits.Add(1)
	}))
	defer elsewhere.Close()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer gateway.Close()

	pc, err := NewPortkeyClient(&config.Config{PortkeyBaseURL: gateway.URL, PortkeyAllowHTTP: true, PortkeyAPIKey: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pc.Converse(context.Background(), "sys", []ConversationMessage{GetUserTextMessage("hi")}, nil)
	if err == nil {
		t.Fatal("redirect was followed without error")
	}
	if elsewhereHits.Load() != 0 {
		t.Errorf("redirect target received %d requests", elsewhereHits.Load())
	}
}

func TestPortkeyClient_TruncatesErrorBody(t *testing.T) {
	body := strings.Repeat("P", 50<<10)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(body))
	}))
	defer gateway.Close()

	pc, err := NewPortkeyClient(&config.Config{PortkeyBaseURL: gateway.URL, PortkeyAllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pc.Converse(context.Background(), "sys", []ConversationMessage{GetUserTextMessage("hi")}, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(err.Error()) > maxErrorBody+200 {
		t.Errorf("error is %d bytes, want about %d", len(err.Error()), maxErrorBody)
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Errorf("error does not say it was truncated: %.100s", err.Error())
	}
}

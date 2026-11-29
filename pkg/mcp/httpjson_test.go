package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteJSONErrorIsJSON(t *testing.T) {
	rr := httptest.NewRecorder()
	writeJSONError(rr, http.StatusNotFound, `unknown "integration"`)

	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q，应为 application/json", ct)
	}
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d，应为 404", rr.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("body 不是合法 JSON: %v / %q", err, rr.Body.String())
	}
	if body["error"] != `unknown "integration"` {
		t.Fatalf("error 字段被改写: %q", body["error"])
	}
}

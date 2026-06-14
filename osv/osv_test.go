package osv_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamnd/osv-cli/osv"
)

// mockQueryResponse builds a minimal OSV query JSON response.
func mockQueryResponse(vulns ...map[string]any) []byte {
	resp := map[string]any{"vulns": vulns}
	b, _ := json.Marshal(resp)
	return b
}

func mockVuln(id, summary string) map[string]any {
	return map[string]any{
		"id":        id,
		"summary":   summary,
		"details":   "Some details about " + id,
		"published": "2021-08-25T14:44:52Z",
		"modified":  "2023-01-27T05:04:41Z",
		"severity": []map[string]any{
			{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
		"affected": []map[string]any{
			{"package": map[string]any{"name": "numpy", "ecosystem": "PyPI"}},
		},
	}
}

func defaultTestConfig(serverURL string) osv.Config {
	cfg := osv.DefaultConfig()
	cfg.BaseURL = serverURL
	cfg.Rate = 0
	return cfg
}

func TestQuery(t *testing.T) {
	var capturedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %q, want POST", r.Method)
		}
		if !strings.HasSuffix(r.URL.Path, "/query") {
			t.Errorf("path = %q, want /query", r.URL.Path)
		}
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mockQueryResponse(
			mockVuln("GHSA-6p56-wp2h-9hxr", "NumPy Buffer Overflow"),
			mockVuln("GHSA-fpfv-jqm9-f5jm", "NumPy vuln 2"),
		))
	}))
	defer srv.Close()

	cfg := defaultTestConfig(srv.URL)
	c := osv.NewClient(cfg)

	vulns, err := c.Query(context.Background(), "PyPI", "numpy", "1.19.0", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(vulns) != 2 {
		t.Fatalf("len(vulns) = %d, want 2", len(vulns))
	}
	if vulns[0].ID != "GHSA-6p56-wp2h-9hxr" {
		t.Errorf("vulns[0].ID = %q, want GHSA-6p56-wp2h-9hxr", vulns[0].ID)
	}
	if vulns[0].Summary != "NumPy Buffer Overflow" {
		t.Errorf("vulns[0].Summary = %q", vulns[0].Summary)
	}
	if vulns[0].CVSSScore == "" {
		t.Error("expected CVSSScore to be set")
	}
	if len(vulns[0].Packages) == 0 || vulns[0].Packages[0] != "numpy" {
		t.Errorf("Packages = %v, want [numpy]", vulns[0].Packages)
	}
	// verify request body contains package + ecosystem
	var reqBody map[string]any
	if err := json.Unmarshal(capturedBody, &reqBody); err != nil {
		t.Fatalf("parse captured body: %v", err)
	}
	pkg, _ := reqBody["package"].(map[string]any)
	if pkg["name"] != "numpy" {
		t.Errorf("request body package.name = %v, want numpy", pkg["name"])
	}
	if pkg["ecosystem"] != "PyPI" {
		t.Errorf("request body package.ecosystem = %v, want PyPI", pkg["ecosystem"])
	}
	if reqBody["version"] != "1.19.0" {
		t.Errorf("request body version = %v, want 1.19.0", reqBody["version"])
	}
}

func TestQueryNoVersion(t *testing.T) {
	var capturedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mockQueryResponse(mockVuln("GHSA-0000-0000-0000", "test vuln")))
	}))
	defer srv.Close()

	cfg := defaultTestConfig(srv.URL)
	c := osv.NewClient(cfg)

	_, err := c.Query(context.Background(), "PyPI", "requests", "", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	var reqBody map[string]any
	if err := json.Unmarshal(capturedBody, &reqBody); err != nil {
		t.Fatalf("parse captured body: %v", err)
	}
	if _, ok := reqBody["version"]; ok {
		t.Error("version field should be omitted when empty")
	}
}

func TestQueryLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mockQueryResponse(
			mockVuln("GHSA-0001-0001-0001", "vuln 1"),
			mockVuln("GHSA-0002-0002-0002", "vuln 2"),
			mockVuln("GHSA-0003-0003-0003", "vuln 3"),
		))
	}))
	defer srv.Close()

	cfg := defaultTestConfig(srv.URL)
	c := osv.NewClient(cfg)

	vulns, err := c.Query(context.Background(), "PyPI", "numpy", "", 2)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(vulns) != 2 {
		t.Errorf("len(vulns) = %d, want 2 (limit applied)", len(vulns))
	}
}

func TestGetVuln(t *testing.T) {
	raw := mockVuln("GHSA-6p56-wp2h-9hxr", "NumPy Buffer Overflow (Disputed)")
	raw["details"] = "A detailed description of the vulnerability."
	b, _ := json.Marshal(raw)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %q, want GET", r.Method)
		}
		if !strings.Contains(r.URL.Path, "GHSA-6p56-wp2h-9hxr") {
			t.Errorf("path = %q, want it to contain the vuln ID", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	cfg := defaultTestConfig(srv.URL)
	c := osv.NewClient(cfg)

	v, err := c.GetVuln(context.Background(), "GHSA-6p56-wp2h-9hxr")
	if err != nil {
		t.Fatalf("GetVuln: %v", err)
	}
	if v.ID != "GHSA-6p56-wp2h-9hxr" {
		t.Errorf("ID = %q, want GHSA-6p56-wp2h-9hxr", v.ID)
	}
	if v.Summary != "NumPy Buffer Overflow (Disputed)" {
		t.Errorf("Summary = %q", v.Summary)
	}
	if v.Details != "A detailed description of the vulnerability." {
		t.Errorf("Details = %q", v.Details)
	}
	if v.Published != "2021-08-25" {
		t.Errorf("Published = %q, want 2021-08-25", v.Published)
	}
	if v.Modified != "2023-01-27" {
		t.Errorf("Modified = %q, want 2023-01-27", v.Modified)
	}
	if v.CVSSScore == "" {
		t.Error("expected CVSSScore to be set")
	}
}

func TestRetry503(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mockQueryResponse(mockVuln("GHSA-0000-0000-0000", "recovered")))
	}))
	defer srv.Close()

	cfg := defaultTestConfig(srv.URL)
	cfg.Retries = 5
	c := osv.NewClient(cfg)

	start := time.Now()
	vulns, err := c.Query(context.Background(), "PyPI", "numpy", "1.19.0", 0)
	if err != nil {
		t.Fatalf("Query after retry: %v", err)
	}
	if len(vulns) == 0 {
		t.Error("expected at least one vuln after retry")
	}
	if hits != 3 {
		t.Errorf("server saw %d hits, want 3", hits)
	}
	if time.Since(start) < 500*time.Millisecond {
		t.Error("retries did not back off")
	}
}

func TestShortDate(t *testing.T) {
	raw := mockVuln("GHSA-0001-0001-0001", "test")
	b, _ := json.Marshal(raw)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	cfg := defaultTestConfig(srv.URL)
	c := osv.NewClient(cfg)

	v, err := c.GetVuln(context.Background(), "GHSA-0001-0001-0001")
	if err != nil {
		t.Fatalf("GetVuln: %v", err)
	}
	// "2021-08-25T14:44:52Z" -> "2021-08-25"
	if len(v.Published) != 10 {
		t.Errorf("Published = %q, want 10-char date", v.Published)
	}
}

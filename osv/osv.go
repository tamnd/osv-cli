// Package osv is the library behind the osv command line:
// the HTTP client, request shaping, and typed data models for the
// Google OSV (Open Source Vulnerabilities) API.
//
// The Client here is the spine every command shares. It sets a real
// User-Agent, paces requests to stay polite, and retries transient
// failures (429 and 5xx) with exponential backoff.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Host is the OSV API host.
const Host = "api.osv.dev"

// BaseURL is the OSV v1 API base URL.
const BaseURL = "https://api.osv.dev/v1"

// SiteURL is the OSV web site, used by Locate.
const SiteURL = "https://osv.dev"

// Config holds all tunables for the OSV client.
type Config struct {
	BaseURL   string
	UserAgent string
	Rate      time.Duration // min gap between requests
	Timeout   time.Duration
	Retries   int
}

// DefaultConfig returns the recommended defaults.
func DefaultConfig() Config {
	return Config{
		BaseURL:   BaseURL,
		UserAgent: "osv-cli/0.1.0 (github.com/tamnd/osv-cli)",
		Rate:      200 * time.Millisecond,
		Timeout:   15 * time.Second,
		Retries:   3,
	}
}

// Client talks to the OSV API.
type Client struct {
	cfg  Config
	http *http.Client
	mu   sync.Mutex
	last time.Time
}

// NewClient returns a Client using the supplied Config.
func NewClient(cfg Config) *Client {
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: cfg.Timeout},
	}
}

// --- output types ---

// Vuln is a flat record extracted from the OSV API response.
type Vuln struct {
	ID        string   `json:"id"                kit:"id"`
	Summary   string   `json:"summary"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Details   string   `json:"details,omitempty" kit:"body"`
	CVSSScore string   `json:"cvss_score,omitempty"`
	Packages  []string `json:"affected_packages,omitempty"`
}

// --- wire types (internal, OSV API shapes) ---

type wireQueryRequest struct {
	Package *wirePackage `json:"package,omitempty"`
	Version string       `json:"version,omitempty"`
}

type wirePackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type wireQueryResponse struct {
	Vulns []wireVuln `json:"vulns"`
}

type wireVuln struct {
	ID         string         `json:"id"`
	Summary    string         `json:"summary"`
	Details    string         `json:"details"`
	Published  string         `json:"published"`
	Modified   string         `json:"modified"`
	Affected   []wireAffected `json:"affected"`
	Severity   []wireSeverity `json:"severity"`
	References []wireRef      `json:"references"`
}

type wireAffected struct {
	Package wirePackage `json:"package"`
}

type wireSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type wireRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// flatten converts a raw wireVuln into the clean Vuln record.
func flatten(raw wireVuln) *Vuln {
	v := &Vuln{
		ID:        raw.ID,
		Summary:   raw.Summary,
		Details:   raw.Details,
		Published: shortDate(raw.Published),
		Modified:  shortDate(raw.Modified),
	}
	// CVSSScore: find CVSS_V3 entry
	for _, s := range raw.Severity {
		if s.Type == "CVSS_V3" {
			v.CVSSScore = s.Score
			break
		}
	}
	// Packages: collect unique affected package names
	seen := map[string]bool{}
	for _, a := range raw.Affected {
		if a.Package.Name != "" && !seen[a.Package.Name] {
			seen[a.Package.Name] = true
			v.Packages = append(v.Packages, a.Package.Name)
		}
	}
	return v
}

// shortDate trims an RFC3339 timestamp to YYYY-MM-DD.
func shortDate(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}

// --- public API ---

// Query returns vulnerabilities affecting the given package (and optionally version).
// If version is empty, all known vulnerabilities for the package are returned.
// If limit > 0, results are truncated to that count.
func (c *Client) Query(ctx context.Context, ecosystem, name, version string, limit int) ([]Vuln, error) {
	req := wireQueryRequest{
		Package: &wirePackage{
			Name:      name,
			Ecosystem: ecosystem,
		},
	}
	if version != "" {
		req.Version = version
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal query: %w", err)
	}
	rawURL := c.cfg.BaseURL + "/query"
	resp, err := c.post(ctx, rawURL, body)
	if err != nil {
		return nil, err
	}
	var qr wireQueryResponse
	if err := json.Unmarshal(resp, &qr); err != nil {
		return nil, fmt.Errorf("decode osv query response: %w", err)
	}
	vulns := make([]Vuln, 0, len(qr.Vulns))
	for _, v := range qr.Vulns {
		vulns = append(vulns, *flatten(v))
		if limit > 0 && len(vulns) >= limit {
			break
		}
	}
	return vulns, nil
}

// GetVuln fetches a single vulnerability by ID (GHSA-xxx, CVE-xxx, or OSV-xxx).
func (c *Client) GetVuln(ctx context.Context, id string) (*Vuln, error) {
	rawURL := c.cfg.BaseURL + "/vulns/" + id
	body, err := c.get(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	var raw wireVuln
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode osv vuln response: %w", err)
	}
	return flatten(raw), nil
}

// post performs a paced, retried POST with JSON body and returns the raw body.
func (c *Client) post(ctx context.Context, rawURL string, jsonBody []byte) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff(attempt)):
			}
		}
		body, retry, err := c.doPost(ctx, rawURL, jsonBody)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry {
			return nil, err
		}
	}
	return nil, fmt.Errorf("post %s: %w", rawURL, lastErr)
}

func (c *Client) doPost(ctx context.Context, rawURL string, jsonBody []byte) (body []byte, retry bool, err error) {
	c.pace()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, true, fmt.Errorf("http %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("http %d", resp.StatusCode)
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, true, err
	}
	return b, false, nil
}

// get performs a paced, retried GET and returns the raw body.
func (c *Client) get(ctx context.Context, rawURL string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff(attempt)):
			}
		}
		body, retry, err := c.doGet(ctx, rawURL)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry {
			return nil, err
		}
	}
	return nil, fmt.Errorf("get %s: %w", rawURL, lastErr)
}

func (c *Client) doGet(ctx context.Context, rawURL string) (body []byte, retry bool, err error) {
	c.pace()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, true, fmt.Errorf("http %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("http %d", resp.StatusCode)
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, true, err
	}
	return b, false, nil
}

// pace blocks until at least Rate has elapsed since the last request.
func (c *Client) pace() {
	if c.cfg.Rate <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if wait := c.cfg.Rate - time.Since(c.last); wait > 0 {
		time.Sleep(wait)
	}
	c.last = time.Now()
}

func backoff(attempt int) time.Duration {
	d := time.Duration(attempt) * 500 * time.Millisecond
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

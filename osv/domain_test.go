package osv

import (
	"testing"

	"github.com/tamnd/any-cli/kit"
)

// These tests are offline: they exercise the URI driver's pure string functions
// and the host wiring (mint, body, resolve), which need no network.

func TestDomainInfo(t *testing.T) {
	info := Domain{}.Info()
	if info.Scheme != "osv" {
		t.Errorf("Scheme = %q, want osv", info.Scheme)
	}
	if len(info.Hosts) == 0 || info.Hosts[0] != Host {
		t.Errorf("Hosts = %v, want [%s]", info.Hosts, Host)
	}
	if info.Identity.Binary != "osv" {
		t.Errorf("Identity.Binary = %q, want osv", info.Identity.Binary)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct{ in, typ, id string }{
		{"GHSA-6p56-wp2h-9hxr", "vuln", "GHSA-6p56-wp2h-9hxr"},
		{"CVE-2021-44228", "vuln", "CVE-2021-44228"},
		{"OSV-2021-1234", "vuln", "OSV-2021-1234"},
		{"https://osv.dev/vulnerability/GHSA-6p56-wp2h-9hxr", "vuln", "GHSA-6p56-wp2h-9hxr"},
		{"PyPI:numpy", "package", "PyPI:numpy"},
		{"numpy", "query", "numpy"},
	}
	for _, tc := range cases {
		typ, id, err := Domain{}.Classify(tc.in)
		if err != nil || typ != tc.typ || id != tc.id {
			t.Errorf("Classify(%q) = (%q, %q, %v), want (%q, %q, nil)",
				tc.in, typ, id, err, tc.typ, tc.id)
		}
	}
}

func TestClassifyEmpty(t *testing.T) {
	_, _, err := Domain{}.Classify("")
	if err == nil {
		t.Error("expected error for empty input, got nil")
	}
}

func TestLocate(t *testing.T) {
	cases := []struct {
		uriType, id, want string
	}{
		{"vuln", "GHSA-6p56-wp2h-9hxr", "https://osv.dev/vulnerability/GHSA-6p56-wp2h-9hxr"},
		{"query", "numpy", "https://osv.dev/list?q=numpy"},
		{"package", "PyPI:numpy", "https://osv.dev/list?q=PyPI%3Anumpy"},
	}
	for _, tc := range cases {
		got, err := Domain{}.Locate(tc.uriType, tc.id)
		if err != nil || got != tc.want {
			t.Errorf("Locate(%q, %q) = (%q, %v), want (%q, nil)", tc.uriType, tc.id, got, err, tc.want)
		}
	}
}

func TestLocateInvalidType(t *testing.T) {
	_, err := Domain{}.Locate("page", "GHSA-6p56-wp2h-9hxr")
	if err == nil {
		t.Error("expected error for unknown type, got nil")
	}
}

// TestHostWiring mounts the driver in a kit Host and checks the round trip:
// mint, body, and resolve. The init() in domain.go registers the domain.
func TestHostWiring(t *testing.T) {
	h, err := kit.Open()
	if err != nil {
		t.Fatal(err)
	}

	v := &Vuln{
		ID:      "GHSA-6p56-wp2h-9hxr",
		Summary: "NumPy Buffer Overflow (Disputed)",
		Details: "A buffer overflow was discovered in NumPy.",
	}

	u, err := h.Mint(v)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if want := "osv://vuln/GHSA-6p56-wp2h-9hxr"; u.String() != want {
		t.Errorf("Mint = %q, want %q", u.String(), want)
	}

	if body, ok := h.Body(v); !ok || body == "" {
		t.Errorf("Body = (%q, %v), want non-empty", body, ok)
	}

	got, err := h.ResolveOn("osv", "CVE-2021-44228")
	if err != nil || got.String() != "osv://vuln/CVE-2021-44228" {
		t.Errorf("ResolveOn = (%q, %v), want osv://vuln/CVE-2021-44228", got.String(), err)
	}
}

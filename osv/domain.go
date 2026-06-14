package osv

import (
	"context"
	"fmt"
	"strings"

	"github.com/tamnd/any-cli/kit"
	"github.com/tamnd/any-cli/kit/errs"
)

// domain.go exposes the OSV (Open Source Vulnerabilities) API as a kit Domain
// so a multi-domain host (ant) can blank-import it, and the standalone osv binary
// shares the same ops.
//
//	import _ "github.com/tamnd/osv-cli/osv"
func init() { kit.Register(Domain{}) }

// Domain is the OSV driver. It carries no state; the per-run client is
// built by newClient.
type Domain struct{}

// Info describes the scheme, hostnames matched from pasted links, and the
// identity used for the binary's help and version.
func (Domain) Info() kit.DomainInfo {
	return kit.DomainInfo{
		Scheme: "osv",
		Hosts:  []string{Host},
		Identity: kit.Identity{
			Binary: "osv",
			Short:  "Query the Google OSV open source vulnerability database.",
			Long: `osv reads public vulnerability data from the Google OSV API,
shapes it into clean records, and prints output that pipes into the rest of your
tools. No API key required.`,
			Site: SiteURL,
			Repo: "https://github.com/tamnd/osv-cli",
		},
	}
}

// Register installs the client factory and every operation onto app.
func (Domain) Register(app *kit.App) {
	app.SetClient(newClient)

	// query: vulnerabilities for a package (and optional version)
	kit.Handle(app, kit.OpMeta{
		Name:    "query",
		Group:   "read",
		List:    true,
		Summary: "Query vulnerabilities for a package",
		URIType: "vuln",
		Args: []kit.Arg{
			{Name: "name", Help: "package name"},
			{Name: "version", Help: "package version (optional, omit for all versions)", Optional: true},
		},
	}, queryVulns)

	// vuln: get a single vulnerability by ID
	kit.Handle(app, kit.OpMeta{
		Name:     "vuln",
		Group:    "read",
		Single:   true,
		Summary:  "Fetch a vulnerability by ID (GHSA-xxx or CVE-xxx)",
		URIType:  "vuln",
		Resolver: true,
		Args:     []kit.Arg{{Name: "id", Help: "vulnerability ID (GHSA-xxx or CVE-xxx)"}},
	}, getVuln)
}

// newClient builds the client from the host-resolved config.
func newClient(_ context.Context, cfg kit.Config) (any, error) {
	c := DefaultConfig()
	if cfg.UserAgent != "" {
		c.UserAgent = cfg.UserAgent
	}
	if cfg.Rate > 0 {
		c.Rate = cfg.Rate
	}
	if cfg.Retries > 0 {
		c.Retries = cfg.Retries
	}
	if cfg.Timeout > 0 {
		c.Timeout = cfg.Timeout
	}
	return NewClient(c), nil
}

// --- input structs ---

type queryInput struct {
	Name      string  `kit:"arg"          help:"package name"`
	Version   string  `kit:"arg"          help:"package version (optional, omit for all versions)"`
	Ecosystem string  `kit:"flag"         help:"ecosystem: PyPI, npm, Go, Maven, NuGet, RubyGems, crates.io (default: PyPI)"`
	Limit     int     `kit:"flag,inherit" help:"max results"`
	Client    *Client `kit:"inject"`
}

type vulnInput struct {
	ID     string  `kit:"arg"    help:"vulnerability ID (GHSA-xxx or CVE-xxx)"`
	Client *Client `kit:"inject"`
}

// --- handlers ---

func queryVulns(ctx context.Context, in queryInput, emit func(*Vuln) error) error {
	eco := in.Ecosystem
	if eco == "" {
		eco = "PyPI"
	}
	vulns, err := in.Client.Query(ctx, eco, in.Name, in.Version, in.Limit)
	if err != nil {
		return mapErr(err)
	}
	for i := range vulns {
		if err := emit(&vulns[i]); err != nil {
			return err
		}
	}
	return nil
}

func getVuln(ctx context.Context, in vulnInput, emit func(*Vuln) error) error {
	v, err := in.Client.GetVuln(ctx, in.ID)
	if err != nil {
		return mapErr(err)
	}
	return emit(v)
}

// --- Resolver: pure string functions, no network ---

// Classify turns a vulnerability ID or OSV URL into (type, id).
func (Domain) Classify(input string) (uriType, id string, err error) {
	input = strings.TrimSpace(input)
	upper := strings.ToUpper(input)
	// bare GHSA, CVE, or OSV IDs
	if strings.HasPrefix(upper, "GHSA-") || strings.HasPrefix(upper, "CVE-") || strings.HasPrefix(upper, "OSV-") {
		return "vuln", input, nil
	}
	// osv.dev vulnerability URLs
	if strings.Contains(input, "osv.dev/vulnerability/") {
		parts := strings.Split(input, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			p := parts[i]
			u := strings.ToUpper(p)
			if strings.HasPrefix(u, "GHSA-") || strings.HasPrefix(u, "CVE-") || strings.HasPrefix(u, "OSV-") {
				return "vuln", p, nil
			}
		}
	}
	// package reference: "PyPI:numpy"
	if strings.Contains(input, ":") {
		return "package", input, nil
	}
	// bare name: treat as a query
	if input != "" {
		return "query", input, nil
	}
	return "", "", errs.Usage("unrecognized OSV reference: %q", input)
}

// Locate returns the canonical OSV web URL for a (type, id).
func (Domain) Locate(uriType, id string) (string, error) {
	switch uriType {
	case "vuln":
		return SiteURL + "/vulnerability/" + id, nil
	case "query":
		return SiteURL + "/list?q=" + urlEscape(id), nil
	case "package":
		return SiteURL + "/list?q=" + urlEscape(id), nil
	}
	return "", errs.Usage("osv has no resource type %q", uriType)
}

// --- helpers ---

func urlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '~':
			b.WriteRune(r)
		default:
			b.WriteString("%" + fmt.Sprintf("%02X", r))
		}
	}
	return b.String()
}

// mapErr converts library errors to kit error kinds with the right exit codes.
func mapErr(err error) error {
	return err
}

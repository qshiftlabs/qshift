// Package support knows which release branches of crypto libraries still get security fixes.
package support

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Branch is a release line and the last day it gets fixes; Until "" means support has ended at an unknown date.
type Branch struct {
	Prefix string
	Until  string
}

// Product is a library with its branches; versions newer than every branch are taken as supported.
type Product struct {
	Name string
	// Upgrade names the branch to move to
	Upgrade  string
	Branches []Branch
}

// Products by lower-case name. Sources: OpenSSL release strategy (openssl.org/policies/releasestrat,
// endoflife.date/openssl, checked 2026-12-05); Mbed TLS BRANCHES.md (checked 2026-12-05: only 3.6 LTS
// until March 2027 and 4.1 LTS until March 2029 are supported, every other branch is not).
var Products = map[string]Product{
	"openssl": {Name: "OpenSSL", Upgrade: "OpenSSL 3.5 LTS (supported until 2030-04-08)", Branches: []Branch{
		{"0", ""},
		{"1.0.0", "2015-12-31"},
		{"1.0.1", "2016-12-31"},
		{"1.0.2", "2019-12-31"},
		{"1.1.0", "2019-09-11"},
		{"1.1.1", "2023-09-11"},
		{"3.0", "2026-09-07"},
		{"3.1", "2025-03-14"},
		{"3.2", "2025-11-23"},
		{"3.3", "2026-04-09"},
		{"3.4", "2026-10-22"},
		{"3.5", "2030-04-08"},
		{"3.6", "2026-11-01"},
		{"4.0", "2027-05-14"},
		{"4.1", "2027-11-23"},
	}},
	"mbedtls": {Name: "Mbed TLS", Upgrade: "Mbed TLS 4.1 LTS (supported until March 2029) or 3.6 LTS (until March 2027)", Branches: []Branch{
		{"0", ""},
		{"1", ""},
		{"2", ""},
		{"3.0", ""},
		{"3.1", ""},
		{"3.2", ""},
		{"3.3", ""},
		{"3.4", ""},
		{"3.5", ""},
		{"3.6", "2027-03-31"},
		{"4.0", ""},
		{"4.1", "2029-03-31"},
	}},
}

// Status is the support of one version.
type Status struct {
	Product string
	// Branch is the release line the version belongs to
	Branch string
	// Ended is true when the branch gets no more security fixes at now
	Ended bool
	// Until is the last day of support, "" when unknown
	Until   string
	Upgrade string
}

var lead = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)

func parts(v string) []int {
	m := lead.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return nil
	}
	var out []int
	for _, s := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// Check finds the branch of version; ok is false for an unknown product, a version without numbers,
// or a version newer than every listed branch.
func Check(product, version string, now time.Time) (Status, bool) {
	p, found := Products[strings.ToLower(product)]
	v := parts(version)
	if !found || v == nil {
		return Status{}, false
	}
	best := -1
	bestLen := 0
	for i, b := range p.Branches {
		bp := parts(b.Prefix)
		if len(bp) > len(v) || len(bp) <= bestLen {
			continue
		}
		match := true
		for j := range bp {
			if bp[j] != v[j] {
				match = false
				break
			}
		}
		if match {
			best, bestLen = i, len(bp)
		}
	}
	if best < 0 {
		return Status{}, false
	}
	b := p.Branches[best]
	st := Status{Product: p.Name, Branch: b.Prefix, Until: b.Until, Upgrade: p.Upgrade}
	if b.Until == "" {
		st.Ended = true
	} else if end, err := time.Parse("2006-01-02", b.Until); err == nil {
		st.Ended = now.After(end.Add(24 * time.Hour))
	}
	return st, true
}

// Sentence says what the status means, for a finding.
func (s Status) Sentence(version string) string {
	if s.Until == "" {
		return s.Product + " " + version + " is from the " + s.Branch + " branch, which no longer gets security fixes."
	}
	return s.Product + " " + version + " is from the " + s.Branch + " branch, which has had no security fixes since " + s.Until + "."
}

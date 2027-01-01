package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/probe/sshprobe"
	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
	"github.com/qshiftlabs/qshift/internal/report/text"
)

type target struct {
	scheme string // tls, ssh, or the mail protocol smtp, imap, pop3 reached with STARTTLS
	addr   string // host:port
}

// startTLS is the protocol to switch to TLS with, "" for a server that starts with TLS (or ssh)
func (t target) startTLS() string {
	if t.scheme == "tls" || t.scheme == "ssh" {
		return ""
	}
	return t.scheme
}

const maxParallelProbes = 16

// default port per scheme
var schemePorts = map[string]string{"tls": "443", "ssh": "22", tlsprobe.StartTLSSMTP: "25", tlsprobe.StartTLSIMAP: "143", tlsprobe.StartTLSPOP3: "110",
	tlsprobe.StartTLSPostgres: "5432", tlsprobe.StartTLSLDAP: "389", tlsprobe.StartTLSFTP: "21"}

// schemes that start with TLS on their own port
var implicitTLSPorts = map[string]string{"https": "443", "ldaps": "636", "ftps": "990"}

// parseTarget accepts host, host:port, tls://host:port, ssh://host[:port] and smtp://, imap://, pop3://, postgres://,
// ldap://, ftp://host[:port]; a bare host:port on such a port (25, 587, 143, 110, 5432, 389, 21) is probed through its
// switch to TLS
func parseTarget(s string) (target, error) {
	t := target{scheme: "tls"}
	explicit := false
	if i := strings.Index(s, "://"); i >= 0 {
		t.scheme = strings.ToLower(s[:i])
		s = s[i+3:]
		explicit = true
	}
	s = strings.TrimSuffix(s, "/")
	port, ok := schemePorts[t.scheme]
	if p, tls := implicitTLSPorts[t.scheme]; tls {
		port, ok, t.scheme = p, true, "tls"
	} else if t.scheme == "postgresql" {
		port, ok, t.scheme = "5432", true, tlsprobe.StartTLSPostgres
	}
	if !ok {
		return t, fmt.Errorf("unknown scheme %q (use tls://, ssh://, smtp://, imap://, pop3://, postgres://, ldap:// or ftp://)", t.scheme)
	}
	if _, _, err := net.SplitHostPort(s); err != nil {
		s = net.JoinHostPort(strings.Trim(s, "[]"), port)
	}
	host, p, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return t, fmt.Errorf("bad target %q", s)
	}
	if !explicit {
		if m := tlsprobe.StartTLSForPort(p); m != "" {
			t.scheme = m
		}
	}
	t.addr = s
	return t, nil
}

func cmdProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rf := addReportFlags(fs)
	timeout := fs.Duration("timeout", 8*time.Second, "time limit per connection")
	sni := fs.String("sni", "", "server name to send and check in the certificate (default: the host)")
	nmapFile := fs.String("nmap", "", "also probe the TLS, mail and SSH ports an nmap XML file (nmap -sV -oX) lists as open")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if len(pos) == 0 && *nmapFile == "" {
		fmt.Fprintln(stderr, "usage: qshift probe [--nmap FILE] TARGET... (host[:port], tls://host:port, ssh://host[:port], smtp://, imap://, pop3://host[:port])")
		return exitError
	}
	profile, threshold, err := rf.check()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	var targets []target
	for _, p := range pos {
		t, err := parseTarget(p)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		targets = append(targets, t)
	}
	if *nmapFile != "" {
		more, err := nmapTargets(*nmapFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		if len(more) == 0 {
			fmt.Fprintf(stderr, "%s: no open TLS, mail or SSH port\n", *nmapFile)
			if len(targets) == 0 {
				return exitError
			}
		}
		targets = append(targets, more...)
		if len(pos) == 0 {
			pos = []string{*nmapFile}
		}
	}
	set, err := loadRules("")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}

	res := &model.ScanResult{Tool: "qshift", Version: version, Root: strings.Join(pos, " "), StartedAt: time.Now().UTC(), Findings: []model.Finding{}}
	type outcome struct {
		findings []model.Finding
		detail   any
		summary  string
		err      error
	}
	outs := make([]outcome, len(targets))
	var wg sync.WaitGroup
	//a big nmap file must not open hundreds of connections at once
	limit := make(chan struct{}, maxParallelProbes)
	for i, t := range targets {
		wg.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			now := time.Now()
			switch t.scheme {
			case "ssh":
				r, err := sshprobe.Probe(t.addr, *timeout)
				if err != nil {
					outs[i].err = err
					return
				}
				outs[i] = outcome{findings: r.Findings(), detail: r, summary: sshSummary(r)}
			default:
				o := tlsprobe.Options{Timeout: *timeout, ServerName: *sni, Now: now, StartTLS: t.startTLS()}
				r, err := tlsprobe.Probe(t.addr, o)
				if err != nil {
					outs[i].err = err
					return
				}
				if host, port, err := net.SplitHostPort(t.addr); err == nil && *sni == "" {
					if _, err := netip.ParseAddr(host); err != nil {
						ctx, cancel := context.WithTimeout(context.Background(), *timeout)
						addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
						cancel()
						tlsprobe.CheckBackends(r, host, port, uniqueAddrs(addrs), o)
					}
				}
				outs[i] = outcome{findings: r.Findings(now), detail: r, summary: tlsSummary(r)}
			}
		})
	}
	wg.Wait()

	failed := 0
	for i, o := range outs {
		if o.err != nil {
			fmt.Fprintf(stderr, "%s://%s: %s\n", targets[i].scheme, text.Clean(targets[i].addr), text.Clean(o.err.Error()))
			res.Warnings = append(res.Warnings, fmt.Sprintf("not checked: %s://%s (%s)", targets[i].scheme, text.Clean(targets[i].addr), text.Clean(o.err.Error())))
			failed++
			continue
		}
		res.Findings = append(res.Findings, o.findings...)
		res.Endpoints = append(res.Endpoints, o.detail)
		if *rf.format == "text" {
			fmt.Fprintln(stdout, o.summary)
		}
	}
	res.FinishedAt = time.Now().UTC()
	applyGrade(res, profile)
	if len(res.Endpoints) == 0 {
		noGrade(res)
	}
	if *rf.cqPath != "" && len(res.Findings) > 0 {
		fmt.Fprintln(stderr, "note: a Code Quality report lists findings in files only, so it has none of the server findings")
	}
	code := emit(res, set, rf.opts(threshold, ""), stdout, stderr)
	//a server that could not be checked is an error, even when the others hit --fail-on
	if failed > 0 {
		return exitError
	}
	return code
}

func tlsSummary(r *tlsprobe.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n  versions: %s\n", r.Endpoint(), strings.Join(r.Versions, ", "))
	var names []string
	for _, g := range r.Groups {
		names = append(names, g.Name)
	}
	if len(names) > 0 {
		fmt.Fprintf(&b, "  TLS 1.3 groups: %s\n", strings.Join(names, ", "))
	}
	if r.Default != "" {
		fmt.Fprintf(&b, "  a current client gets: %s\n", r.Default)
	}
	if r.HTTP3 != nil && r.HTTP3.Group != "" {
		fmt.Fprintf(&b, "  over HTTP/3 (QUIC): %s\n", r.HTTP3.Group)
	}
	if len(r.Chain) > 0 {
		c := r.Chain[0]
		key := c.KeyAlg
		if c.KeyBits > 0 && c.KeyAlg == "RSA" {
			key = fmt.Sprintf("RSA-%d", c.KeyBits)
		}
		trust := "trusted"
		if !r.Trusted {
			trust = "not trusted"
		}
		//names and the banner come from the server: no control characters to the terminal
		fmt.Fprintf(&b, "  certificate: %s, %s, signed %s by %s, until %s, %s\n", text.Clean(c.Subject), text.Clean(key), text.Clean(c.SigAlg), text.Clean(c.Issuer), c.NotAfter.Format("2006-01-02"), trust)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "  note: %s\n", text.Clean(n))
	}
	return b.String()
}

func sshSummary(r *sshprobe.Result) string {
	return fmt.Sprintf("ssh://%s\n  %s\n  key exchange: %s\n  host keys: %s\n", r.Address, text.Clean(r.Banner), text.Clean(strings.Join(r.Kex, ", ")), text.Clean(strings.Join(r.HostKeys, ", ")))
}

// uniqueAddrs drops repeated addresses, IPv4 first
func uniqueAddrs(all []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range all {
		if a = a.Unmap(); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(x, y netip.Addr) int {
		if x.Is4() != y.Is4() {
			if x.Is4() {
				return -1
			}
			return 1
		}
		return x.Compare(y)
	})
	return out
}

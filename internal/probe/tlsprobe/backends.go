package tlsprobe

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// MaxBackends is how many addresses of one name get their own handshake
const MaxBackends = 8

// Backend is what a current client gets from one address of the name
type Backend struct {
	Address string `json:"address"`
	// Default is the group a current client negotiates there, "" when the handshake failed
	Default    string `json:"defaultGroup,omitempty"`
	Version    string `json:"version,omitempty"`
	Error      string `json:"error,omitempty"`
	pq         bool
	unroutable bool
}

// CheckBackends does one browser-like handshake with every address in addrs (the addresses host
// resolves to), sending host as SNI, and notes when they do not all give post-quantum key exchange.
// Load-balanced names can mix updated and old servers; the full probe sees only one of them.
func CheckBackends(res *Result, host, port string, addrs []netip.Addr, opts Options) {
	if len(addrs) < 2 {
		return
	}
	if len(addrs) > MaxBackends {
		addrs = addrs[:MaxBackends]
	}
	if opts.ServerName == "" {
		opts.ServerName = host
	}
	d := &net.Dialer{}
	if opts.Dialer != nil {
		cp := *opts.Dialer
		d = &cp
	}
	if opts.Timeout == 0 {
		opts.Timeout = defaultTimeout
	}
	d.Timeout = opts.Timeout
	opts.Dialer = d
	parallel := maxParallel
	if opts.StartTLS != "" {
		parallel = 2
	}
	out := make([]Backend, len(addrs))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			b := Backend{Address: net.JoinHostPort(a.Unmap().String(), port)}
			conn, err := dialTLS(opts, b.Address, browserConfig(opts.ServerName))
			if err != nil {
				b.Error = shortErr(err)
				b.unroutable = errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL)
			} else {
				st := conn.ConnectionState()
				conn.Close()
				b.Version = VersionName(st.Version)
				if st.CurveID != 0 {
					b.Default = st.CurveID.String()
				}
				b.pq = st.Version == tls.VersionTLS13 && isPQGroup(uint16(st.CurveID))
			}
			out[i] = b
		}()
	}
	wg.Wait()
	var pq, classic, failed []string
	unroutable := 0
	kept := out[:0]
	for _, b := range out {
		//a checker without IPv6 (or IPv4) cannot say anything about those addresses
		if b.unroutable {
			unroutable++
			continue
		}
		kept = append(kept, b)
		switch {
		case b.Error != "":
			failed = append(failed, b.Address)
		case b.pq:
			pq = append(pq, b.Address)
		default:
			classic = append(classic, b.Address+" ("+b.Default+")")
		}
	}
	if len(kept) > 1 {
		res.Backends = kept
	}
	if unroutable > 0 {
		res.Notes = append(res.Notes, strconv.Itoa(unroutable)+" addresses of this name not checked: no route to them from this checker (IPv6 or IPv4 missing here)")
	}
	res.BackendsMixed = len(pq) > 0 && len(classic) > 0
	if res.BackendsMixed {
		res.Notes = append(res.Notes, "the addresses of this name differ: post-quantum key exchange on "+strings.Join(pq, ", ")+", classic on "+strings.Join(classic, ", "))
	}
	if len(failed) > 0 {
		res.Notes = append(res.Notes, "no handshake with "+strings.Join(failed, ", ")+" (checked "+strconv.Itoa(len(kept))+" addresses of this name)")
	}
}

func isPQGroup(id uint16) bool {
	i := slices.IndexFunc(Groups, func(g GroupInfo) bool { return g.ID == id })
	return i >= 0 && Groups[i].Kind != KindClassic
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s) > 80 {
		s = s[i+2:]
	}
	return s
}

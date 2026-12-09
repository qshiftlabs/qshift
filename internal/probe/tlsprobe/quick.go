package tlsprobe

import (
	"crypto/tls"
	"net"
)

// Kex is what one browser-like handshake gets from a server: the light check for the hosts a web page loads
type Kex struct {
	Address string `json:"address"`
	Version string `json:"version"`
	Group   string `json:"group"`
	// PQ is true for a post-quantum or hybrid group
	PQ bool `json:"pq"`
}

// QuickKex does one handshake with a browser-like client, offering X25519MLKEM768 first, and reports what it got
func QuickKex(addr string, opts Options) (Kex, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Kex{}, err
	}
	if opts.Timeout == 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.ServerName == "" {
		opts.ServerName = host
	}
	d := &net.Dialer{}
	if opts.Dialer != nil {
		cp := *opts.Dialer
		d = &cp
	}
	d.Timeout = opts.Timeout
	opts.Dialer = d
	conn, err := dialTLS(opts, addr, browserConfig(opts.ServerName))
	if err != nil {
		return Kex{}, err
	}
	defer conn.Close()
	st := conn.ConnectionState()
	k := Kex{Address: addr, Version: tls.VersionName(st.Version)}
	if st.CurveID != 0 {
		k.Group = st.CurveID.String()
		for _, g := range Groups {
			if g.ID == uint16(st.CurveID) {
				k.Group = g.Name
				k.PQ = g.Kind == KindPQ || g.Kind == KindHybrid
			}
		}
	}
	return k, nil
}

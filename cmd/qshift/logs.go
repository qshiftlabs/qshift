package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/qshiftlabs/qshift/internal/logs"
)

const logFormatHint = `No line named the TLS group of the connection. In nginx add it to the access log:

  log_format pq '$remote_addr [$time_local] "$request" $status "$http_user_agent" $ssl_protocol $ssl_curve $ssl_curves';
  access_log /var/log/nginx/pq.log pq;

$ssl_curve is the group the connection got (nginx 1.21.5 or newer), $ssl_curves the groups the
client offered. In HAProxy (3.0 or newer) add %[ssl_fc_curve] and, with tune.ssl.capture-buffer-size
set, %[ssl_fc_eclist_bin(1),hex] to the log-format. Caddy 2.11 does not log the group
(its JSON tls.curve field is read once a Caddy release has it). Any other
log works too when its lines carry the group name or its hex id (0x11ec).
`

func cmdLogs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text or json")
	top := fs.Int("top", 10, "client families to list")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: qshift logs FILE... [--format json] [--top N]\n\nCounts the TLS groups an access log shows (nginx $ssl_curve), post-quantum or classic, and which\nclients are still classic. Reads .gz files too; - reads stdin. Nothing leaves your computer.\n\n")
		fs.PrintDefaults()
	}
	files, err := parseInterspersed(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if !textOrJSON(*format, stderr) {
		return exitError
	}
	if len(files) == 0 {
		fs.Usage()
		return exitError
	}
	var s logs.Stats
	for _, f := range files {
		if err := readLog(&s, f); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", f, err)
			return exitError
		}
	}
	s.Done()
	if *format == "json" {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(s); err != nil {
			return exitError
		}
		return exitOK
	}
	writeLogStats(stdout, &s, *top)
	return exitOK
}

func readLog(s *logs.Stats, name string) error {
	var r io.Reader = os.Stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
		if strings.HasSuffix(name, ".gz") {
			z, err := gzip.NewReader(f)
			if err != nil {
				return err
			}
			defer z.Close()
			r = z
		}
	}
	return s.Read(r)
}

func pct(n, of int) string {
	return fmt.Sprintf("%.1f %%", float64(n)*100/float64(of))
}

func writeLogStats(w io.Writer, s *logs.Stats, top int) {
	fmt.Fprintf(w, "%d %s read, %d with the TLS group logged\n", s.Lines, plural(s.Lines, "line", "lines"), s.WithTLS)
	if s.WithTLS == 0 {
		fmt.Fprintf(w, "\n%s", logFormatHint)
		return
	}
	fmt.Fprintf(w, "\nPost-quantum key exchange: %d of %d connections (%s)\n", s.PQ, s.WithTLS, pct(s.PQ, s.WithTLS))
	for _, g := range s.Groups {
		kind := "classic"
		if g.Kind != "classic" {
			kind = "post-quantum"
		}
		fmt.Fprintf(w, "  %-22s %8d  %7s  %s\n", g.Name, g.Count, pct(g.Count, s.WithTLS), kind)
	}
	if s.Offered > 0 {
		fmt.Fprintf(w, "\nClients that offered a post-quantum group: %d of %d (%s)\n", s.OfferedPQ, s.Offered, pct(s.OfferedPQ, s.Offered))
	}
	if len(s.Clients) > 0 {
		fmt.Fprintln(w, "\nBy client, most classic connections first:")
		for i, c := range s.Clients {
			if i == top {
				fmt.Fprintf(w, "  ... %d more (--top)\n", len(s.Clients)-top)
				break
			}
			fmt.Fprintf(w, "  %-22s %8d  %7s post-quantum\n", c.Name, c.Total, pct(c.PQ, c.Total))
		}
	}
	fmt.Fprintln(w)
	switch {
	case s.PQ == 0 && s.OfferedPQ > 0:
		fmt.Fprintf(w, "The server picks no post-quantum group although %s of the clients offer one: turn on X25519MLKEM768 (qshift fix, or the guides at qshiftlabs.com/guides). Clients without it keep their classic group, so nothing breaks.\n", pct(s.OfferedPQ, s.Offered))
	case s.PQ == 0:
		fmt.Fprintln(w, "The server picks no post-quantum group. Turn on X25519MLKEM768 (qshift fix, or the guides at qshiftlabs.com/guides); clients without it keep their classic group. Log $ssl_curves too to see how many clients offer it.")
	case s.OfferedPQGotClassic > 0:
		fmt.Fprintf(w, "%d of the connections that offered a post-quantum group got a classic one: some server behind this log has X25519MLKEM768 off or not first in its list (qshift fix, or the guides at qshiftlabs.com/guides).\n", s.OfferedPQGotClassic)
	case s.Offered < s.WithTLS:
		fmt.Fprintln(w, "The server gives post-quantum key exchange. Log $ssl_curves too to see whether the classic connections above came from clients that do not offer it (old browsers, scripts, bots).")
	default:
		fmt.Fprintln(w, "The server already gives post-quantum key exchange to every client that offers it; the classic ones above did not offer it (old browsers, scripts, bots). Updating those clients raises the share.")
	}
}

// textOrJSON checks a --format value of a command that writes text or json
func textOrJSON(format string, stderr io.Writer) bool {
	if format == "text" || format == "json" {
		return true
	}
	fmt.Fprintf(stderr, "unknown format %q: use text or json\n", format)
	return false
}

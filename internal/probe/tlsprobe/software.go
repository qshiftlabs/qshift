package tlsprobe

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"time"
)

// Software is what answers HTTPS on the server, read from the headers of one HEAD / request.
// Platform is a short id for the website's how-to-fix guides, empty when the headers do not tell.
type Software struct {
	Server       string `json:"server,omitempty"`
	Platform     string `json:"platform,omitempty"`
	PlatformName string `json:"platformName,omitempty"`
}

// platform ids, also used by the website
var platformNames = map[string]string{
	"cloudflare": "Cloudflare",
	"cloudfront": "Amazon CloudFront",
	"akamai":     "Akamai",
	"fastly":     "Fastly",
	"azure":      "Azure Front Door",
	"google":     "Google Cloud",
	"vercel":     "Vercel",
	"netlify":    "Netlify",
	"github":     "GitHub Pages",
	"awselb":     "Amazon Elastic Load Balancing",
	"qrator":     "Qrator",
	"nginx":      "nginx",
	"apache":     "Apache",
	"litespeed":  "LiteSpeed",
	"iis":        "Microsoft IIS",
	"caddy":      "Caddy",
	"envoy":      "Envoy",
	"haproxy":    "HAProxy",
	"f5":         "F5 BIG-IP",
}

// ClassifySoftware names the platform from the host name and the response headers: CDN and hosting
// headers first, since they sit in front of the web server. A platform is only named when the headers
// show it; Server alone is kept as it is (github.com itself also says "Server: GitHub.com").
func ClassifySoftware(host string, h http.Header) Software {
	server := strings.TrimSpace(h.Get("Server"))
	s := strings.ToLower(server)
	via := strings.ToLower(h.Get("Via"))
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	fastly := h.Get("X-Fastly-Request-Id") != "" || strings.HasPrefix(h.Get("X-Served-By"), "cache-")
	id := ""
	switch {
	//GitHub Pages: a *.github.io host, or a custom domain where GitHub's server answers through Fastly
	case strings.HasSuffix(host, ".github.io") || (s == "github.com" && fastly && h.Get("X-Github-Request-Id") != ""):
		id = "github"
	case h.Get("Cf-Ray") != "" || s == "cloudflare":
		id = "cloudflare"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(via, "cloudfront"):
		id = "cloudfront"
	case strings.HasPrefix(s, "akamai"):
		id = "akamai"
	case fastly:
		id = "fastly"
	case h.Get("X-Azure-Ref") != "":
		id = "azure"
	case h.Get("X-Vercel-Id") != "":
		id = "vercel"
	case h.Get("X-Nf-Request-Id") != "":
		id = "netlify"
	//gws and ESF are Google's own sites and APIs, not Google Cloud hosting
	case s == "google frontend" || via == "1.1 google":
		id = "google"
	case strings.HasPrefix(s, "awselb"):
		id = "awselb"
	case strings.HasPrefix(s, "qrator"):
		id = "qrator"
	case s == "bigip" || strings.HasPrefix(s, "big-ip"):
		id = "f5"
	case strings.HasPrefix(s, "nginx"), strings.HasPrefix(s, "openresty"):
		id = "nginx"
	case strings.HasPrefix(s, "apache"):
		id = "apache"
	case strings.Contains(s, "litespeed"):
		id = "litespeed"
	case strings.HasPrefix(s, "microsoft-iis"):
		id = "iis"
	case strings.HasPrefix(s, "caddy"):
		id = "caddy"
	case strings.HasPrefix(s, "envoy"):
		id = "envoy"
	case strings.HasPrefix(s, "haproxy"):
		id = "haproxy"
	}
	return Software{Server: server, Platform: id, PlatformName: platformNames[id]}
}

// detectSoftware sends HEAD / over TLS and reads the headers; any failure leaves Software empty,
// since the port may not speak HTTP at all
const maxHeadBytes = 64 << 10

func detectSoftware(res *Result, addr string, opts Options) {
	conn, err := tls.DialWithDialer(opts.Dialer, "tcp", addr, &tls.Config{
		ServerName:         opts.ServerName,
		InsecureSkipVerify: true, // only the headers are read
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(opts.Timeout))
	req, err := http.NewRequest(http.MethodHead, "https://"+opts.ServerName+"/", nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "qshift-probe")
	req.Close = true
	if req.Write(conn) != nil {
		return
	}
	//only the headers matter: cap what a server can make us read
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, maxHeadBytes)), req)
	if err != nil {
		return
	}
	resp.Body.Close()
	res.h3Port = altSvcH3(resp.Header.Values("Alt-Svc"), opts.ServerName)
	if sw := ClassifySoftware(opts.ServerName, resp.Header); sw.Server != "" || sw.Platform != "" {
		res.Software = &sw
	}
}

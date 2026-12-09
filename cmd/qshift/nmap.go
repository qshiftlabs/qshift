package main

import (
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
)

// nmapRun is the part of nmap's XML output (nmap -oX) that names open ports and their services.
type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
			Type string `xml:"type,attr"`
		} `xml:"hostnames>hostname"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			Port     string `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name   string `xml:"name,attr"`
				Tunnel string `xml:"tunnel,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

// services nmap names that speak TLS from the first byte
var nmapTLSServices = map[string]bool{
	"https": true, "ssl": true, "https-alt": true, "imaps": true, "pop3s": true, "smtps": true, "submissions": true,
	"ldaps": true, "ftps": true, "ircs-u": true,
}

// ports that are TLS by convention: nmap calls an old-TLS-only server there plain http when its own TLS
// cannot connect
var nmapTLSPorts = map[string]bool{
	"443": true, "465": true, "636": true, "853": true, "989": true, "990": true, "993": true, "995": true,
	"4443": true, "5061": true, "6443": true, "8443": true, "9443": true, "10443": true,
}

// services nmap names that upgrade to TLS with STARTTLS
var nmapStartTLS = map[string]string{
	"smtp": tlsprobe.StartTLSSMTP, "submission": tlsprobe.StartTLSSMTP,
	"imap": tlsprobe.StartTLSIMAP, "pop3": tlsprobe.StartTLSPOP3,
	"postgresql": tlsprobe.StartTLSPostgres, "ldap": tlsprobe.StartTLSLDAP, "ftp": tlsprobe.StartTLSFTP,
}

// nmapTargets reads an nmap XML file and returns a probe target for each open TCP port that runs TLS,
// STARTTLS (mail, PostgreSQL, LDAP, FTP) or SSH. The host name nmap was given is used when there is one, so the certificate
// name can be checked; otherwise the address.
func nmapTargets(file string) ([]target, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("%s: not an nmap XML file (nmap -oX): %v", file, err)
	}
	var out []target
	seen := map[target]bool{}
	for _, h := range run.Hosts {
		host := ""
		for _, n := range h.Hostnames {
			if n.Type == "user" || host == "" {
				host = n.Name
			}
		}
		if host == "" {
			for _, a := range h.Addresses {
				if a.Type == "ipv4" || a.Type == "ipv6" {
					host = a.Addr
					break
				}
			}
		}
		if host == "" {
			continue
		}
		for _, p := range h.Ports {
			if p.Protocol != "tcp" || p.State.State != "open" {
				continue
			}
			name := strings.ToLower(p.Service.Name)
			t := target{addr: net.JoinHostPort(host, p.Port)}
			switch {
			case name == "ssh":
				t.scheme = "ssh"
			case p.Service.Tunnel == "ssl" || nmapTLSServices[name] || nmapTLSPorts[p.Port]:
				t.scheme = "tls"
			case nmapStartTLS[name] != "":
				t.scheme = nmapStartTLS[name]
			default:
				continue
			}
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out, nil
}

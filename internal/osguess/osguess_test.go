package osguess

import (
	"strings"
	"testing"

	"netcrawler/internal/store"
)

func port(n int, name, product, version, extra string) store.HostPort {
	return store.HostPort{Port: n, Service: store.Service{Name: name, Product: product, Version: version, Extra: extra}}
}

func TestOf(t *testing.T) {
	cases := []struct {
		name    string
		host    store.Host
		family  string
		os      string
		certain bool
		reason  string
	}{
		{"ubuntu ssh", store.Host{Ports: []store.HostPort{port(22, "ssh", "OpenSSH", "9.6p1 Ubuntu 3ubuntu13.5", "Ubuntu Linux; protocol 2.0")}},
			Linux, "Ubuntu", true, "SSH Port 22: OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 (Ubuntu Linux; protocol 2.0)"},
		{"debian 12", store.Host{Ports: []store.HostPort{port(22, "ssh", "OpenSSH", "9.2p1 Debian 2+deb12u3", "protocol 2.0"), port(80, "http", "nginx", "1.22.1", "")}},
			Linux, "Debian 12", true, "SSH Port 22"},
		{"windows", store.Host{Hostname: "DESKTOP-4KQ7P2M.fritz.box", Ports: []store.HostPort{
			port(135, "msrpc", "Microsoft Windows RPC", "", ""), port(445, "microsoft-ds", "", "", ""), port(3389, "ms-wbt-server", "Microsoft Terminal Services", "", "")}},
			Windows, "Windows", true, "Hostname „DESKTOP-4KQ7P2M.fritz.box“"},
		{"rdp only", store.Host{Ports: []store.HostPort{port(3389, "", "", "", "")}}, Windows, "Windows", false, "Port 3389 offen"},
		{"fritzbox", store.Host{Hostname: "fritz.box", Ports: []store.HostPort{port(80, "http", "AVM FRITZ!Box http config", "", ""), port(53, "domain", "dnsmasq", "", "")}},
			Device, "FRITZ!OS", true, "Web Port 80: AVM FRITZ!Box http config"},
		{"synology with samba", store.Host{Ports: []store.HostPort{port(445, "netbios-ssn", "Samba smbd", "4", ""), port(5000, "http", "Synology DiskStation Manager", "", "")}},
			Device, "Synology DSM", true, "Web Port 5000"},
		{"iphone", store.Host{Ports: []store.HostPort{port(62078, "iphone-sync", "", "", "")}}, IOS, "iOS/iPadOS", true, "Port 62078"},
		{"samba only", store.Host{Ports: []store.HostPort{port(445, "netbios-ssn", "Samba smbd", "4.6.2", "")}}, Linux, "Linux", false, "SMB Port 445: Samba smbd 4.6.2"},
		{"pfsense", store.Host{Ports: []store.HostPort{port(443, "https", "nginx", "", ""), port(22, "ssh", "OpenSSH", "9.3", "FreeBSD 20230316; protocol 2.0"), port(80, "http", "", "", "pfSense")}},
			BSD, "pfSense", true, ""},
		{"centos", store.Host{Ports: []store.HostPort{port(80, "http", "Apache httpd", "2.4.6", "(CentOS)")}}, Linux, "CentOS", true, ""},
	}
	for _, c := range cases {
		g, ok := Of(c.host)
		if !ok {
			t.Errorf("%s: no guess", c.name)
			continue
		}
		if g.Family != c.family || g.Name != c.os || g.Certain != c.certain {
			t.Errorf("%s: got %s/%q certain=%v, want %s/%q certain=%v (%v)", c.name, g.Family, g.Name, g.Certain, c.family, c.os, c.certain, g.Reasons)
		}
		if c.reason != "" && (len(g.Reasons) == 0 || !strings.HasPrefix(g.Reasons[0], c.reason)) {
			t.Errorf("%s: reasons %q, want first starting with %q", c.name, g.Reasons, c.reason)
		}
	}
}

func TestNoHints(t *testing.T) {
	for _, h := range []store.Host{
		{},
		{Hostname: "drucker.fritz.box", Ports: []store.HostPort{port(80, "http", "", "", ""), port(9100, "jetdirect", "", "", "")}},
		{Ports: []store.HostPort{port(443, "https", "nginx", "1.24.0", "")}},
	} {
		if g, ok := Of(h); ok {
			t.Errorf("%+v: unexpected guess %+v", h, g)
		}
	}
}

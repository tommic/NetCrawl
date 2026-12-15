// Package servicecat sorts detected services into a few categories (web,
// remote access, file sharing, …) for grouped views and the export.
package servicecat

import (
	"sort"
	"strconv"
	"strings"
)

// Category IDs, in display order.
const (
	Web      = "web"
	Remote   = "remote"
	Files    = "files"
	Database = "database"
	Mail     = "mail"
	Network  = "network"
	Media    = "media"
	Printer  = "printer"
	Other    = "other"
)

// Order lists all categories in display order.
var Order = []string{Web, Remote, Files, Database, Mail, Network, Media, Printer, Other}

// Labels are the German display names.
var Labels = map[string]string{
	Web:      "Web",
	Remote:   "Fernzugriff",
	Files:    "Dateifreigabe",
	Database: "Datenbanken",
	Mail:     "Mail",
	Network:  "Netzdienste",
	Media:    "Medien & Smart Home",
	Printer:  "Drucker",
	Other:    "Sonstiges",
}

// byName maps service names (as nmap reports them, lower case) to a
// category.
var byName = map[string]string{}

func init() {
	for cat, names := range map[string][]string{
		Web: {"http", "https", "http-proxy", "http-alt", "https-alt", "http-mgmt", "webcache", "vnc-http", "upnp-http"},
		Remote: {"ssh", "telnet", "ms-wbt-server", "rdp", "vnc", "x11", "rlogin", "login", "shell", "exec",
			"wsman", "wsmans", "teamviewer", "anydesk", "nomachine", "nx"},
		Files: {"microsoft-ds", "netbios-ssn", "smb", "nfs", "nfsd", "mountd", "ftp", "ftps", "ftp-data", "afp",
			"afpovertcp", "rsync", "tftp", "webdav", "iscsi", "iscsi-target", "svn", "git"},
		Database: {"mysql", "postgresql", "ms-sql-s", "ms-sql-m", "oracle", "oracle-tns", "redis", "mongodb", "mongod",
			"memcached", "elasticsearch", "couchdb", "cassandra", "influxdb"},
		Mail: {"smtp", "smtps", "submission", "submissions", "imap", "imaps", "pop3", "pop3s", "lmtp", "sieve"},
		Network: {"domain", "dns", "ntp", "snmp", "ldap", "ldaps", "kerberos", "kerberos-sec", "kpasswd5", "upnp", "ssdp",
			"rpcbind", "msrpc", "epmap", "dhcp", "bgp", "ident", "pptp", "openvpn", "isakmp", "globalcatldap", "syslog",
			"zeroconf", "mdns", "llmnr", "tor-orport"},
		Media: {"rtsp", "mqtt", "secure-mqtt", "sip", "sip-tls", "daap", "airplay", "raop", "plex", "sonos",
			"spotify", "upnp-av", "dlna", "chromecast", "homekit", "hap"},
		Printer: {"ipp", "ipps", "printer", "jetdirect", "pdl-datastream", "lpd"},
	} {
		for _, n := range names {
			byName[n] = cat
		}
	}
}

// byPort is the fallback when the service name says nothing.
var byPort = map[int]string{
	80: Web, 443: Web, 8000: Web, 8008: Web, 8080: Web, 8081: Web, 8443: Web, 8888: Web,
	22: Remote, 23: Remote, 3389: Remote, 5900: Remote, 5901: Remote, 5985: Remote, 5986: Remote,
	21: Files, 139: Files, 445: Files, 548: Files, 873: Files, 2049: Files, 3260: Files,
	1433: Database, 1521: Database, 3306: Database, 5432: Database, 6379: Database, 9200: Database, 11211: Database, 27017: Database,
	25: Mail, 110: Mail, 143: Mail, 465: Mail, 587: Mail, 993: Mail, 995: Mail,
	53: Network, 88: Network, 111: Network, 123: Network, 135: Network, 161: Network, 389: Network, 636: Network, 1900: Network,
	554: Media, 1883: Media, 5060: Media, 8123: Media, 8883: Media, 32400: Media,
	515: Printer, 631: Printer, 9100: Printer,
}

// byProduct catches software whose protocol says little (e.g. a web UI
// that is really a media server or a smart home hub).
var byProduct = []struct{ substr, cat string }{
	{"plex", Media}, {"home assistant", Media}, {"jellyfin", Media}, {"emby", Media},
	{"sonos", Media}, {"homebridge", Media}, {"node-red", Media}, {"zigbee2mqtt", Media},
	{"cups", Printer},
}

// Of returns the category of a service: by product, then by service name,
// then by port; Other if nothing fits.
func Of(name, product string, port int) string {
	p := strings.ToLower(product)
	for _, b := range byProduct {
		if p != "" && strings.Contains(p, b.substr) {
			return b.cat
		}
	}
	n := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "ssl/")
	if c, ok := byName[n]; ok {
		return c
	}
	if c, ok := byPort[port]; ok && (n == "" || n == "unknown" || strings.HasSuffix(n, "?")) {
		return c
	}
	return Other
}

// Rule assigns services to a category before the built-in assignment.
// Kind is "product" (software name contains Value, case-insensitive),
// "service" (protocol name equals Value) or "port" (port number).
type Rule struct {
	Kind, Value, Category string
}

// Custom is a category created by an administrator.
type Custom struct {
	ID, Label string
}

// Set is the built-in assignment plus the administrators' categories and
// rules.
type Set struct {
	products []Rule // longest value first
	services map[string]string
	ports    map[int]string
	labels   map[string]string
	order    []string
}

// Builtin is the set without custom categories or rules.
var Builtin = NewSet(nil, nil)

// NewSet combines the built-in categories with custom ones and rules.
// Rules for unknown categories are ignored.
func NewSet(custom []Custom, rules []Rule) *Set {
	s := &Set{services: map[string]string{}, ports: map[int]string{}, labels: map[string]string{}}
	for k, v := range Labels {
		s.labels[k] = v
	}
	s.order = append(s.order, Order[:len(Order)-1]...)
	for _, c := range custom {
		if _, ok := s.labels[c.ID]; ok {
			continue
		}
		s.labels[c.ID] = c.Label
		s.order = append(s.order, c.ID)
	}
	s.order = append(s.order, Other)
	for _, r := range rules {
		if _, ok := s.labels[r.Category]; !ok {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(r.Value))
		switch r.Kind {
		case "product":
			if v != "" {
				s.products = append(s.products, Rule{r.Kind, v, r.Category})
			}
		case "service":
			s.services[strings.TrimPrefix(v, "ssl/")] = r.Category
		case "port":
			if p, err := strconv.Atoi(v); err == nil {
				s.ports[p] = r.Category
			}
		}
	}
	sort.SliceStable(s.products, func(i, j int) bool { return len(s.products[i].Value) > len(s.products[j].Value) })
	return s
}

// Of returns the category of a service: the administrators' rules first
// (software, then protocol, then port), then the built-in assignment.
func (s *Set) Of(name, product string, port int) string {
	p := strings.ToLower(product)
	for _, r := range s.products {
		if p != "" && strings.Contains(p, r.Value) {
			return r.Category
		}
	}
	if c, ok := s.services[strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "ssl/")]; ok {
		return c
	}
	if c, ok := s.ports[port]; ok {
		return c
	}
	return Of(name, product, port)
}

// Label returns the display name of a category.
func (s *Set) Label(cat string) string {
	if l, ok := s.labels[cat]; ok {
		return l
	}
	return cat
}

// Order lists all categories in display order: built-in, custom, Other.
func (s *Set) Order() []string { return s.order }

// IsBuiltin reports whether cat is a built-in category.
func IsBuiltin(cat string) bool {
	_, ok := Labels[cat]
	return ok
}

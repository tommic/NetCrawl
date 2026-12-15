package servicecat

import "testing"

func TestOf(t *testing.T) {
	cases := []struct {
		name, product string
		port          int
		want          string
	}{
		{"http", "nginx", 80, Web},
		{"https", "", 443, Web},
		{"ssl/http", "", 8443, Web},
		{"ssh", "OpenSSH", 22, Remote},
		{"ms-wbt-server", "", 3389, Remote},
		{"microsoft-ds", "Samba smbd", 445, Files},
		{"mysql", "MariaDB", 3306, Database},
		{"smtp", "Postfix", 25, Mail},
		{"domain", "dnsmasq", 53, Network},
		{"rtsp", "", 554, Media},
		{"ipp", "CUPS", 631, Printer},
		{"jetdirect", "", 9100, Printer},
		{"http", "Plex Media Server httpd", 32400, Media}, // product wins
		{"http", "Home Assistant", 8123, Media},           // product wins
		{"unknown", "", 3306, Database},                   // port fallback
		{"", "", 22, Remote},                              // port fallback
		{"tcpwrapped", "", 22, Other},                     // named, but not a known protocol
		{"unknown", "", 40000, Other},                     // nothing fits
		{"SSH", "", 2222, Remote},                         // case-insensitive
	}
	for _, c := range cases {
		if got := Of(c.name, c.product, c.port); got != c.want {
			t.Errorf("Of(%q, %q, %d) = %s, want %s", c.name, c.product, c.port, got, c.want)
		}
	}
	for _, c := range Order {
		if Labels[c] == "" {
			t.Errorf("category %s has no label", c)
		}
	}
}

func TestSet(t *testing.T) {
	s := NewSet([]Custom{{"x-backup", "Backup"}, {"web", "Doppelt"}}, []Rule{
		{"port", "8123", Media},
		{"product", "Restic", "x-backup"},
		{"product", "restic rest-server", Files}, // longer wins
		{"service", "ssl/mqtt", Network},
		{"port", "9999", "x-unknown"}, // unknown category: ignored
		{"port", "abc", Web},
	})
	cases := []struct {
		name, product string
		port          int
		want          string
	}{
		{"http", "nginx", 8123, Media},                   // port rule before built-in protocol
		{"http", "Restic REST", 8000, "x-backup"},        // software rule
		{"http", "Restic rest-server 0.12", 8000, Files}, // longest software rule
		{"mqtt", "", 1883, Network},                      // protocol rule
		{"", "", 9999, Other},                            // ignored rule
		{"ssh", "OpenSSH", 22, Remote},                   // built-in
		{"", "", 80, Web},                                // built-in port guess
	}
	for _, c := range cases {
		if got := s.Of(c.name, c.product, c.port); got != c.want {
			t.Errorf("Of(%q, %q, %d) = %q, want %q", c.name, c.product, c.port, got, c.want)
		}
	}
	if s.Label("x-backup") != "Backup" || s.Label("web") != "Web" || s.Label("nope") != "nope" {
		t.Error("labels")
	}
	order := s.Order()
	if order[len(order)-1] != Other || order[len(order)-2] != "x-backup" || len(order) != len(Order)+1 {
		t.Errorf("order = %v", order)
	}
	if Builtin.Of("http", "", 80) != Web || !IsBuiltin(Media) || IsBuiltin("x-backup") {
		t.Error("builtin")
	}
}

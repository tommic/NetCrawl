// Package osguess infers a host's operating system from what the scans
// already collect: the hostname and the services on its open ports
// (product, extra info and protocol from nmap -sV or the built-in
// checks). Real OS fingerprinting (nmap -O) needs raw sockets, which the
// crawler deliberately does without, so this is a best guess with the
// reasons that led to it.
package osguess

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"netcrawler/internal/store"
)

// Families.
const (
	Windows = "windows"
	Linux   = "linux"
	MacOS   = "macos"
	IOS     = "ios"
	Android = "android"
	BSD     = "bsd"
	Device  = "device" // router, NAS, camera … with its own firmware
)

// Labels are the German display names of the families.
var Labels = map[string]string{
	Windows: "Windows",
	Linux:   "Linux",
	MacOS:   "macOS",
	IOS:     "iOS/iPadOS",
	Android: "Android",
	BSD:     "BSD",
	Device:  "Geräte-Firmware",
}

// Guess is the inferred operating system of a host.
type Guess struct {
	Family string // one of the family constants
	// Name is more specific if known ("Ubuntu", "Debian 12", "FRITZ!OS"),
	// else the family label.
	Name string
	// Certain: several hints or one unambiguous hint agree.
	Certain bool
	// Reasons explain the guess, strongest first ("SSH-Banner Port 22: Ubuntu").
	Reasons []string
}

type hint struct {
	family, name, reason string
	weight               int
}

// rule matches a lower-case text.
type rule struct {
	re     *regexp.Regexp
	family string
	name   string // may use $1 from re
	weight int
}

func r(expr, family, name string, weight int) rule {
	return rule{regexp.MustCompile(expr), family, name, weight}
}

// serviceRules apply to "product extra" of a service. Device and
// distribution rules come first: their name is more specific.
var serviceRules = []rule{
	r(`fritz!?\s?box|\bavm\b`, Device, "FRITZ!OS", 4),
	r(`synology|diskstation`, Device, "Synology DSM", 4),
	r(`\bqnap\b`, Device, "QNAP QTS", 4),
	r(`unifi|ubiquiti|edgeos`, Device, "UniFi/Ubiquiti", 4),
	r(`mikrotik|routeros`, Device, "MikroTik RouterOS", 4),
	r(`hikvision`, Device, "Hikvision", 4),
	r(`\bpfsense\b`, BSD, "pfSense", 4),
	r(`\bopnsense\b`, BSD, "OPNsense", 4),
	r(`truenas|freenas`, BSD, "TrueNAS", 3),
	r(`\bfreebsd\b`, BSD, "FreeBSD", 3),
	r(`\bopenbsd\b`, BSD, "OpenBSD", 3),
	r(`raspbian|raspberry`, Linux, "Raspberry Pi OS", 3),
	r(`\bubuntu\b`, Linux, "Ubuntu", 3),
	r(`\bdebian\b.*\+deb(\d+)`, Linux, "Debian $1", 3),
	r(`\bdebian\b`, Linux, "Debian", 3),
	r(`\b(centos|red hat|rhel|fedora|alpine|arch linux|opensuse|suse|rocky|almalinux|gentoo)\b`, Linux, "$1", 3),
	r(`proxmox`, Linux, "Proxmox VE", 3),
	r(`home assistant`, Linux, "Home Assistant OS", 2),
	r(`\bmicrosoft\b|\bwindows\b|\biis\b`, Windows, "Windows", 3),
	r(`mac os x|macos|\bdarwin\b`, MacOS, "macOS", 3),
	r(`\bapple\b|airtunes|airplay`, MacOS, "Apple", 1),
	r(`\blinux\b`, Linux, "Linux", 2),
	r(`samba`, Linux, "Linux", 1),
}

// hostnameRules apply to the hostname (default names of the systems).
var hostnameRules = []rule{
	r(`^fritz\.box$|fritzbox|fritz-box`, Device, "FRITZ!OS", 3),
	r(`^(desktop|laptop)-[a-z0-9]{6,}`, Windows, "Windows", 3),
	r(`iphone|ipad`, IOS, "iOS/iPadOS", 3),
	r(`macbook|imac|mac-mini|macmini|\bmac\b`, MacOS, "macOS", 2),
	r(`android|galaxy|pixel-|redmi|xiaomi|huawei`, Android, "Android", 2),
	r(`raspberrypi|^raspi`, Linux, "Raspberry Pi OS", 2),
	r(`synology|diskstation`, Device, "Synology DSM", 3),
	r(`^unifi|^uap|^usw`, Device, "UniFi/Ubiquiti", 2),
}

// portRules apply to a port by number or protocol name when no product
// says more.
var portRules = []struct {
	port    int
	service string
	hint
}{
	{135, "msrpc", hint{Windows, "Windows", "", 2}},
	{3389, "ms-wbt-server", hint{Windows, "Windows", "", 1}},
	{5985, "", hint{Windows, "Windows", "", 2}}, // WinRM
	{62078, "iphone-sync", hint{IOS, "iOS/iPadOS", "", 3}},
	{548, "afp", hint{MacOS, "macOS", "", 1}},
}

func match(rules []rule, text string) (hint, bool) {
	for _, ru := range rules {
		if m := ru.re.FindStringSubmatchIndex(text); m != nil {
			name := string(ru.re.ExpandString(nil, ru.name, text, m))
			return hint{family: ru.family, name: titleName(name), weight: ru.weight}, true
		}
	}
	return hint{}, false
}

// titleName restores the case of distribution names matched in lower case.
func titleName(s string) string {
	switch s {
	case "centos":
		return "CentOS"
	case "red hat", "rhel":
		return "Red Hat"
	case "opensuse":
		return "openSUSE"
	case "suse":
		return "SUSE"
	case "almalinux":
		return "AlmaLinux"
	case "fedora", "alpine", "rocky", "gentoo":
		return strings.ToUpper(s[:1]) + s[1:]
	case "arch linux":
		return "Arch Linux"
	}
	return s
}

// portName names a port in a reason: "SSH Port 22", "Port 62078 (iphone-sync)".
func portName(p store.HostPort) string {
	n := "Port " + strconv.Itoa(p.Port)
	switch p.Service.Name {
	case "":
		return n
	case "ssh":
		return "SSH " + n
	case "http", "https":
		return "Web " + n
	case "microsoft-ds", "netbios-ssn":
		return "SMB " + n
	case "ms-wbt-server":
		return "RDP " + n
	}
	return n + " (" + p.Service.Name + ")"
}

// Of returns the guess for a host, or ok=false without any hint.
func Of(h store.Host) (Guess, bool) {
	var hints []hint
	if name := strings.ToLower(h.Hostname); name != "" {
		if hi, ok := match(hostnameRules, name); ok {
			hi.reason = "Hostname „" + h.Hostname + "“"
			hints = append(hints, hi)
		}
	}
	for _, p := range h.Ports {
		sv := p.Service
		text := strings.ToLower(strings.TrimSpace(sv.Product + " " + sv.Version + " " + sv.Extra))
		if text != "" {
			if hi, ok := match(serviceRules, text); ok {
				hi.reason = portName(p) + ": " + strings.TrimSpace(sv.Label()+" "+paren(sv.Extra))
				hints = append(hints, hi)
				continue
			}
		}
		for _, pr := range portRules {
			if p.Port == pr.port && (sv.Name == "" || pr.service == "" || sv.Name == pr.service) {
				hi := pr.hint
				hi.reason = portName(p) + " offen"
				if sv.Product != "" {
					hi.reason = portName(p) + ": " + sv.Label()
				}
				hints = append(hints, hi)
				break
			}
		}
	}
	if len(hints) == 0 {
		return Guess{}, false
	}

	score := map[string]int{}
	for _, hi := range hints {
		score[hi.family] += hi.weight
	}
	// Device firmware and BSD appliances often run Samba or a Linux
	// kernel: a specific device wins over the generic Linux hints.
	best := ""
	for fam, s := range score {
		if best == "" || s > score[best] || (s == score[best] && fam < best) {
			best = fam
		}
	}
	if score[Device] >= 3 {
		best = Device
	} else if score[BSD] >= 3 && best == Linux {
		best = BSD
	}
	sort.SliceStable(hints, func(i, j int) bool { return hints[i].weight > hints[j].weight })
	g := Guess{Family: best, Name: Labels[best]}
	specific := false
	for _, hi := range hints {
		if hi.family != best {
			continue
		}
		// The strongest specific name wins ("Ubuntu" over "Linux").
		if !specific && hi.name != "" && hi.name != "Linux" && hi.name != "Windows" {
			g.Name, specific = hi.name, true
		}
		if !contains(g.Reasons, hi.reason) {
			g.Reasons = append(g.Reasons, hi.reason)
		}
	}
	// Certain: the chosen family clearly leads and has a strong hint.
	other := 0
	for fam, s := range score {
		if fam != best {
			other += s
		}
	}
	g.Certain = score[best] >= 3 && other < score[best]/2+1
	return g, true
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return "(" + s + ")"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

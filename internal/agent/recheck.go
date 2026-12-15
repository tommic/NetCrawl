package agent

import (
	"context"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"netcrawler/internal/protocol"
	"netcrawler/internal/result"
	"netcrawler/internal/scanner/tcp"
)

// Recheck of known open ports that didn't answer in the scan.
const (
	recheckAttempts = 2
	// minRecheckTimeout: a recheck waits at least this long, or four
	// times the job's timeout, but never more than MaxJobTimeoutMs.
	minRecheckTimeout = 2 * time.Second
	// recheckConcurrency bounds the hosts rechecked in parallel;
	// recheckPerHost the connections to one host.
	recheckConcurrency = 16
	recheckPerHost     = 4
)

func recheckTimeout(jobTimeoutMs int) time.Duration {
	t := max(minRecheckTimeout, 4*time.Duration(jobTimeoutMs)*time.Millisecond)
	return min(t, MaxJobTimeoutMs*time.Millisecond)
}

// recheck tries the ports of job.Recheck again that the scan didn't find
// open, with a longer timeout and up to recheckAttempts times. A slow
// answer (busy web server, connection limits) then no longer looks like
// a closed port. Ports that answer are added to the result; ports that
// stay silent are listed in res.Rechecked.
//
// Only hosts that answered in this scan are rechecked (for the others
// the server compares nothing), and only ports of the job, so the
// recheck never leaves the job's scope.
func (a *Agent) recheck(ctx context.Context, job *protocol.Job, res *protocol.Result) {
	if len(job.Recheck) == 0 {
		return
	}
	inJob := map[int]bool{}
	for _, p := range job.Ports {
		inJob[p] = true
	}
	type miss struct {
		net   int
		ip    string
		ports []int
	}
	var misses []*miss
	for i, n := range res.Networks {
		for ip, h := range n.Hosts {
			var m []int
			for _, p := range job.Recheck[ip] {
				if inJob[p] && !slices.Contains(h.Ports, p) {
					m = append(m, p)
				}
			}
			if len(m) > 0 {
				slices.Sort(m)
				misses = append(misses, &miss{net: i, ip: ip, ports: slices.Compact(m)})
			}
		}
	}
	if len(misses) == 0 {
		return
	}
	sort.Slice(misses, func(i, j int) bool { return result.CompareIPs(misses[i].ip, misses[j].ip) < 0 })
	timeout := recheckTimeout(job.TimeoutMs)
	total := 0
	for _, m := range misses {
		total += len(m.ports)
	}
	a.Logf("[INFO] Rechecking %d known open port(s) that didn't answer (timeout %s)", total, timeout)

	recovered := map[*miss][]int{}
	var mu sync.Mutex
	for attempt := 0; attempt < recheckAttempts; attempt++ {
		sem := make(chan struct{}, recheckConcurrency)
		var wg sync.WaitGroup
		for _, m := range misses {
			if len(m.ports) == 0 {
				continue
			}
			addr, err := netip.ParseAddr(m.ip)
			if err != nil {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(m *miss, addr netip.Addr) {
				defer func() { <-sem; wg.Done() }()
				open := tcp.Probe(ctx, a.Dial, []netip.Addr{addr}, m.ports, timeout, min(recheckPerHost, len(m.ports))).Open[m.ip]
				if len(open) == 0 {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				recovered[m] = append(recovered[m], open...)
				m.ports = slices.DeleteFunc(m.ports, func(p int) bool { return slices.Contains(open, p) })
			}(m, addr)
		}
		wg.Wait()
		if ctx.Err() != nil {
			// Incomplete: report nothing as confirmed closed.
			return
		}
	}

	for _, m := range misses {
		n := &res.Networks[m.net]
		if ports := recovered[m]; len(ports) > 0 {
			h := n.Hosts[m.ip]
			h.Ports = append(h.Ports, ports...)
			slices.Sort(h.Ports)
			n.Hosts[m.ip] = h
			n.Statistics.OpenPorts += len(ports)
			a.Logf("[INFO] Recheck: %s answered on port(s) %v", m.ip, ports)
		}
		if len(m.ports) > 0 {
			if res.Rechecked == nil {
				res.Rechecked = map[string][]int{}
			}
			res.Rechecked[m.ip] = m.ports
			a.Logf("[INFO] Recheck: %s port(s) %v still closed", m.ip, m.ports)
		}
	}
}

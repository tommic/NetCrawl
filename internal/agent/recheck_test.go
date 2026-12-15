package agent

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"netcrawler/internal/protocol"
	"netcrawler/internal/result"
)

// fakeDial answers per "ip:port": the number of failed attempts before
// the port accepts (-1: never).
type fakeDial struct {
	mu       sync.Mutex
	failures map[string]int
	calls    map[string]int
}

func (d *fakeDial) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls[addr]++
	f, ok := d.failures[addr]
	if !ok || f < 0 || d.calls[addr] <= f {
		return nil, context.DeadlineExceeded
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func TestRecheck(t *testing.T) {
	d := &fakeDial{calls: map[string]int{}, failures: map[string]int{
		"10.0.0.5:80":  1,  // answers on the second try
		"10.0.0.5:443": -1, // really closed
		"10.0.0.6:80":  0,  // answers right away
	}}
	a := &Agent{Dial: d.Dial, Logf: t.Logf}
	res := protocol.Result{Networks: []result.NetworkResult{{
		Network: "10.0.0.0/24",
		Hosts: map[string]result.Host{
			"10.0.0.5": {Ports: []int{22}},
			"10.0.0.6": {Ports: []int{}},
		},
		Statistics: result.Statistics{OpenPorts: 1},
	}}}
	job := &protocol.Job{
		Ports: []int{22, 80, 443}, TimeoutMs: 500,
		Recheck: map[string][]int{
			"10.0.0.5": {22, 80, 443, 8080}, // 22 was found, 8080 isn't in the job
			"10.0.0.6": {80},
			"10.0.0.7": {80}, // didn't answer the scan at all
		},
	}
	a.recheck(context.Background(), job, &res)

	hosts := res.Networks[0].Hosts
	if got := hosts["10.0.0.5"].Ports; !slices.Equal(got, []int{22, 80}) {
		t.Errorf(".5 ports = %v", got)
	}
	if got := hosts["10.0.0.6"].Ports; !slices.Equal(got, []int{80}) {
		t.Errorf(".6 ports = %v", got)
	}
	if n := res.Networks[0].Statistics.OpenPorts; n != 3 {
		t.Errorf("open ports = %d", n)
	}
	if len(res.Rechecked) != 1 || !slices.Equal(res.Rechecked["10.0.0.5"], []int{443}) {
		t.Errorf("rechecked = %v", res.Rechecked)
	}
	want := map[string]int{"10.0.0.5:80": 2, "10.0.0.5:443": 2, "10.0.0.6:80": 1}
	for addr, n := range d.calls {
		if want[addr] != n {
			t.Errorf("%s dialed %d times, want %d", addr, n, want[addr])
		}
	}
	if len(d.calls) != len(want) {
		t.Errorf("dials = %v", d.calls)
	}
}

func TestRecheckNothingToDo(t *testing.T) {
	a := &Agent{Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unexpected dial")
		return nil, nil
	}, Logf: t.Logf}
	res := protocol.Result{Networks: []result.NetworkResult{{Hosts: map[string]result.Host{"10.0.0.5": {Ports: []int{80}}}}}}
	a.recheck(context.Background(), &protocol.Job{Ports: []int{80}}, &res)
	a.recheck(context.Background(), &protocol.Job{Ports: []int{80}, Recheck: map[string][]int{"10.0.0.5": {80}}}, &res)
	if res.Rechecked != nil {
		t.Errorf("rechecked = %v", res.Rechecked)
	}
}

func TestRecheckTimeout(t *testing.T) {
	for ms, want := range map[int]time.Duration{100: 2 * time.Second, 500: 2 * time.Second, 1500: 6 * time.Second, 5000: 10 * time.Second} {
		if got := recheckTimeout(ms); got != want {
			t.Errorf("recheckTimeout(%d) = %s, want %s", ms, got, want)
		}
	}
}

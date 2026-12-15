package server

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"netcrawler/internal/protocol"
	"netcrawler/internal/store"
)

// A network's port timeout goes into its scan jobs, and a delivered port
// scan job lists the known open ports of its targets for the recheck.
func TestPortTimeoutAndRecheckList(t *testing.T) {
	f := newNetFixture(t)
	ctx := context.Background()
	c := withCookie(f.login())
	resp := f.do("POST", "/api/v1/admin/networks", "application/json",
		`{"crawler_id":"lan-1","name":"Heimnetz","targets":["10.0.0.0/24"],"scan_ports":["22","80","443"],"port_timeout_ms":1500}`, c)
	if n := decode[NetworkView](t, resp); resp.StatusCode != http.StatusCreated || n.PortTimeoutMs != 1500 {
		t.Fatalf("create network: %d %+v", resp.StatusCode, n)
	}
	for _, bad := range []string{"50", "10001"} {
		resp := f.do("PUT", "/api/v1/admin/networks/1", "application/json",
			`{"name":"Heimnetz","targets":["10.0.0.0/24"],"port_timeout_ms":`+bad+`}`, c)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("port_timeout_ms %s: %d, want 400", bad, resp.StatusCode)
		}
	}
	if n, _ := f.st.Network(ctx, 1); n.PortTimeout.Milliseconds() != 1500 {
		t.Fatalf("stored timeout %v", n.PortTimeout)
	}

	// Known hosts: .5 with 80 and 8080 (not scanned any more), .6 without ports.
	err := f.st.UpdateInventory(ctx, 1, func(n *store.Network, hosts map[string]*store.Host) ([]string, []store.Event, error) {
		hosts["10.0.0.5"] = &store.Host{FirstSeen: f.now, LastSeen: f.now, Ports: []store.HostPort{{Port: 80}, {Port: 8080}}}
		hosts["10.0.0.6"] = &store.Host{FirstSeen: f.now, LastSeen: f.now}
		t := f.now
		n.DiscoveryDoneAt, n.BaselineDone = &t, true
		return []string{"10.0.0.5", "10.0.0.6"}, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.ScanNow(ctx, "test", 1, protocol.JobKindPorts); err != nil {
		t.Fatal(err)
	}
	var job protocol.Job
	for i := 0; i < 5 && job.Kind != protocol.JobKindPorts; i++ {
		resp := f.signedPollFor("lan-1")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("poll: %d", resp.StatusCode)
		}
		job = decode[protocol.Job](t, resp)
	}
	if job.Kind != protocol.JobKindPorts {
		t.Fatal("no port scan job delivered")
	}
	if job.TimeoutMs != 1500 {
		t.Errorf("job timeout %d, want 1500", job.TimeoutMs)
	}
	if len(job.Recheck) != 1 || !slices.Equal(job.Recheck["10.0.0.5"], []int{80}) {
		t.Errorf("recheck = %v, want 10.0.0.5: [80]", job.Recheck)
	}

	// Only hosts inside the job's targets are listed.
	j := store.Job{Kind: protocol.JobKindPorts, NetworkID: job2ID(1), Targets: []string{"10.0.0.6/32"}, Ports: []int{80}}
	if r := f.server.recheckPorts(ctx, j); r != nil {
		t.Errorf("recheck for other target = %v", r)
	}
	j.Kind = protocol.JobKindDiscovery
	j.Targets = []string{"10.0.0.0/24"}
	if r := f.server.recheckPorts(ctx, j); r != nil {
		t.Errorf("recheck for discovery = %v", r)
	}
}

func job2ID(id int64) *int64 { return &id }

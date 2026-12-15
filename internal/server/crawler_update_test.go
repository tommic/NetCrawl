package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"netcrawler/internal/protocol"
	"netcrawler/internal/store"
	"netcrawler/internal/version"
)

func TestVersionBefore(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.10.3", "0.11.0", true}, {"0.11.0", "0.11.0", false}, {"0.11.0+abc", "0.11.0", false},
		{"0.9.0", "0.11.0", true}, {"1.0.0", "0.11.0", false}, {"v0.12.1-dev", "0.11.0", false}, {"dev", "0.11.0", true},
	} {
		if got := versionBefore(c.a, c.b); got != c.want {
			t.Errorf("versionBefore(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// A crawler that keeps polling with an old version gets one warning an
// hour after its first such poll, and an info event once it has updated.
func TestCrawlerOutdatedEvents(t *testing.T) {
	f := newNetFixture(t)
	ctx := context.Background()
	c := withCookie(f.login())
	if resp := f.do("POST", "/api/v1/admin/networks", "application/json",
		`{"crawler_id":"lan-1","name":"Heimnetz","targets":["10.0.0.0/24"]}`, c); resp.StatusCode != http.StatusCreated {
		t.Fatalf("network: %d", resp.StatusCode)
	}
	poll := func(v string) {
		t.Helper()
		cr, _ := f.st.Crawler(ctx, "lan-1")
		f.secret = cr.Secret
		f.signedPoll(func(h http.Header, _ *int64, _ *[]byte) {
			h.Set(protocol.HeaderCrawlerID, "lan-1")
			h.Set("User-Agent", "netcrawl-agent/"+v)
		})
	}
	events := func() []store.Event {
		t.Helper()
		var out []store.Event
		list, _ := f.st.ListEvents(ctx, store.EventFilter{IncludeBaseline: true})
		for _, e := range list {
			if e.Type == TypeCrawlerOutdated || e.Type == TypeCrawlerUpdated {
				out = append(out, e)
			}
		}
		return out
	}
	view := func() CrawlerView {
		t.Helper()
		for _, v := range decode[[]CrawlerView](t, f.do("GET", "/api/v1/admin/crawlers", "", "", c)) {
			if v.ID == "lan-1" {
				return v
			}
		}
		t.Fatal("crawler missing")
		return CrawlerView{}
	}

	poll("0.10.2")
	start := f.now
	v := view()
	if !v.Outdated || v.SelfUpdate || v.OutdatedSince == nil || !v.OutdatedSince.Equal(start) || v.ServerVersion != version.Version {
		t.Fatalf("view = %+v", v)
	}
	// Within the hour: nothing.
	for i := 0; i < 5; i++ {
		f.now = f.now.Add(10 * time.Minute)
		poll("0.10.2")
		_ = f.server.Tick(ctx)
	}
	if ev := events(); len(ev) != 0 {
		t.Fatalf("early events: %+v", ev)
	}
	// After an hour, while still polling: one warning, not repeated.
	for i := 0; i < 3; i++ {
		f.now = f.now.Add(10 * time.Minute)
		poll("0.10.2")
		_ = f.server.Tick(ctx)
	}
	ev := events()
	if len(ev) != 1 || ev[0].Severity != store.SeverityWarning || ev[0].NetworkID != 1 || ev[0].IP != "" {
		t.Fatalf("events = %+v", ev)
	}
	// A new old version (manual downgrade) restarts the clock.
	poll("0.11.0")
	if v := view(); !v.SelfUpdate || !v.OutdatedSince.Equal(f.now) {
		t.Errorf("after other old version: %+v", v)
	}
	// Updated: one info event.
	f.now = f.now.Add(time.Minute)
	poll(version.Version)
	_ = f.server.Tick(ctx)
	_ = f.server.Tick(ctx)
	ev = events()
	if len(ev) != 2 || ev[0].Type != TypeCrawlerUpdated || ev[0].Severity != store.SeverityInfo {
		t.Fatalf("events after update = %+v", ev)
	}
	if v := view(); v.Outdated || v.OutdatedSince != nil {
		t.Errorf("updated view = %+v", v)
	}
}

// An offline crawler is not warned about: it can't update while offline.
func TestCrawlerOutdatedOffline(t *testing.T) {
	f := newNetFixture(t)
	ctx := context.Background()
	c := withCookie(f.login())
	f.do("POST", "/api/v1/admin/networks", "application/json", `{"crawler_id":"lan-1","name":"Heimnetz","targets":["10.0.0.0/24"]}`, c)
	cr, _ := f.st.Crawler(ctx, "lan-1")
	f.secret = cr.Secret
	f.signedPoll(func(h http.Header, _ *int64, _ *[]byte) {
		h.Set(protocol.HeaderCrawlerID, "lan-1")
		h.Set("User-Agent", "netcrawl-agent/0.10.2")
	})
	f.now = f.now.Add(3 * time.Hour)
	_ = f.server.Tick(ctx)
	list, _ := f.st.ListEvents(ctx, store.EventFilter{IncludeBaseline: true})
	for _, e := range list {
		if e.Type == TypeCrawlerOutdated {
			t.Fatalf("warned about offline crawler: %+v", e)
		}
	}
}

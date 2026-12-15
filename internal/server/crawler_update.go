package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"netcrawler/internal/store"
	"netcrawler/internal/version"
)

// Event types about crawler versions (no IP; one event per network of
// the crawler).
const (
	TypeCrawlerOutdated = "crawler.outdated"
	TypeCrawlerUpdated  = "crawler.updated"
)

// OutdatedWarnAfter: a crawler that still polls with another version
// this long after it was first seen doing so gets a warning – its
// automatic update didn't work.
const OutdatedWarnAfter = time.Hour

// outdatedPollWindow: only crawlers that polled this recently are
// warned about (an offline crawler can't update; it shows as offline).
const outdatedPollWindow = 15 * time.Minute

// outdatedTracker remembers, per crawler, since when it polls with a
// version other than the server's. It lives in memory: a server update
// restarts the server, and the clock starts with the first poll after it.
type outdatedTracker struct {
	mu   sync.Mutex
	byID map[string]*outdatedState
}

type outdatedState struct {
	version string // the crawler's version
	since   time.Time
	warned  bool // a warning was raised for this version
	// announce: some warning was raised, so reaching the server's version
	// is reported (also after a detour over another old version).
	announce bool
}

func newOutdatedTracker() *outdatedTracker {
	return &outdatedTracker{byID: map[string]*outdatedState{}}
}

// seen records a poll. A crawler on the server's version is forgotten
// (Tick then reports the update if it was warned about).
func (t *outdatedTracker) seen(id, agentVersion string, now time.Time) {
	if agentVersion == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.byID[id]
	switch {
	case agentVersion == version.Version:
		if st != nil && !st.announce {
			delete(t.byID, id)
		}
	case st == nil || st.version != agentVersion:
		t.byID[id] = &outdatedState{version: agentVersion, since: now, announce: st != nil && st.announce}
	}
}

// since returns when the crawler was first seen polling with its current,
// outdated version (nil if not known).
func (t *outdatedTracker) since(id, agentVersion string) *time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.byID[id]; st != nil && st.version == agentVersion && agentVersion != version.Version {
		s := st.since
		return &s
	}
	return nil
}

// checkCrawlerVersions raises a warning for every crawler whose update is
// overdue and an info event once a warned crawler runs the server's
// version.
func (s *Server) checkCrawlerVersions(ctx context.Context, now time.Time) {
	crawlers, err := s.st.ListCrawlers(ctx)
	if err != nil {
		s.log.Warn("crawler versions", "err", err)
		return
	}
	type pending struct {
		c       store.Crawler
		typ     string
		sev     string
		message string
	}
	var out []pending
	s.outdated.mu.Lock()
	for _, c := range crawlers {
		st := s.outdated.byID[c.ID]
		if st == nil {
			continue
		}
		switch {
		case c.AgentVersion == version.Version:
			if st.announce {
				out = append(out, pending{c, TypeCrawlerUpdated, store.SeverityInfo,
					fmt.Sprintf("Crawler %s ist jetzt auf Version %s", c.ID, version.Version)})
			}
			delete(s.outdated.byID, c.ID)
		case !st.warned && c.Enabled && c.AgentVersion == st.version && now.Sub(st.since) >= OutdatedWarnAfter &&
			c.LastSeenAt != nil && now.Sub(*c.LastSeenAt) <= outdatedPollWindow:
			st.warned, st.announce = true, true
			out = append(out, pending{c, TypeCrawlerOutdated, store.SeverityWarning,
				fmt.Sprintf("Crawler %s läuft seit über %s noch mit Version %s, der Server hat %s – das automatische Update hat nicht geklappt (Anleitung unter „Netze & Crawler“)",
					c.ID, humanSince(now.Sub(st.since)), st.version, version.Version)})
		}
	}
	s.outdated.mu.Unlock()
	if len(out) == 0 {
		return
	}
	networks, err := s.st.ListNetworks(ctx)
	if err != nil {
		s.log.Warn("crawler versions", "err", err)
		return
	}
	for _, p := range out {
		details, _ := json.Marshal(map[string]string{"crawler_id": p.c.ID, "agent_version": p.c.AgentVersion, "server_version": version.Version})
		for _, n := range networks {
			if n.CrawlerID != p.c.ID {
				continue
			}
			ev := store.Event{At: now, Type: p.typ, Severity: p.sev, Message: p.message, Details: details}
			if _, err := s.applyInventory(ctx, n.ID, func(*store.Network, map[string]*store.Host) ([]string, []store.Event, error) {
				return nil, []store.Event{ev}, nil
			}); err != nil {
				s.log.Warn("crawler version event", "network", n.ID, "err", err)
			}
		}
		_ = s.st.Audit(ctx, "system", p.typ, map[string]any{"crawler_id": p.c.ID, "agent_version": p.c.AgentVersion, "server_version": version.Version})
	}
}

// humanSince: "1 Std.", "3 Std.", "2 Tage".
func humanSince(d time.Duration) string {
	h := int(d.Hours())
	switch {
	case h < 1:
		return fmt.Sprintf("%d Min.", int(d.Minutes()))
	case h < 48:
		return fmt.Sprintf("%d Std.", h)
	}
	return fmt.Sprintf("%d Tage", h/24)
}

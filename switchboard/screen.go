package switchboard

import (
	"fmt"

	"github.com/tsyrenov1987/farvater-core/wire"
)

// ScreenPath is a path's row as the apps' screens draw it (the live chart, the
// list of paths): Status's row without what only the journal reads (answer
// times, volumes, bond legs, goodput), under the same JSON names. Counts a
// path has none of are left out, as both apps read a missing count as 0: most
// of a catalogue's paths carry nothing in a session.
type ScreenPath struct {
	ID             string  `json:"id"`
	Rail           string  `json:"rail"`
	Exit           string  `json:"exit,omitempty"`
	Server         string  `json:"server"`
	Leader         bool    `json:"leader"`
	DelivMean      float64 `json:"deliv_mean"`
	Receipts       int     `json:"receipts,omitempty"`
	P90FirstByteMs int64   `json:"p90_first_byte_ms"`
	Tripped        string  `json:"tripped,omitempty"`
	TrippedLeftMs  int64   `json:"tripped_left_ms,omitempty"`
	Served         int     `json:"served,omitempty"`
	Blocked        int     `json:"blocked,omitempty"`
	Asleep         bool    `json:"asleep,omitempty"`
	UpBytes        int64   `json:"up_bytes,omitempty"`
	DownBytes      int64   `json:"down_bytes,omitempty"`
}

// ScreenStatus is what an app's screen asks for every two seconds while it is
// in sight: the leader, the flow count, each path's row and the latest
// receipts. The names are Status's, so a reader of Status reads it as is; the
// journal keeps reading Status.
type ScreenStatus struct {
	Leader string        `json:"leader"`
	Flows  int64         `json:"flows"`
	Paths  []ScreenPath  `json:"paths"`
	Recent []ReceiptView `json:"recent_receipts"`
}

// Screen returns the screen's snapshot: with hundreds of paths it holds the
// status lock a fraction of the time Status does and says a third as much.
func (s *Switchboard) Screen() ScreenStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	leader := s.b.Leader()
	st := ScreenStatus{Leader: leader, Flows: s.flows.Load(), Paths: make([]ScreenPath, 0, len(s.order))}
	exits := s.exits()
	for _, id := range s.order {
		ps := s.b.State(id)
		c := s.carried[id]
		sp := s.wires[id].Spec()
		st.Paths = append(st.Paths, ScreenPath{
			ID: id, Rail: sp.Rail(), Exit: exits[id], Server: serverName(sp), Leader: id == leader,
			DelivMean: ps.DelivMean(), Receipts: ps.Receipts, P90FirstByteMs: ps.P90FirstByteMs(),
			Tripped: tripName(s.b.Breaker.TrippedSig(id, now)), TrippedLeftMs: s.b.Breaker.TrippedLeftMs(id, now),
			Served: ps.Served, Blocked: ps.Blocked, Asleep: s.b.Asleep(id), UpBytes: c.up.Load(), DownBytes: c.down.Load(),
		})
	}
	st.Recent = s.recentViews()
	return st
}

// exits maps each path to the catalogue's country of its exit, for the paths
// that name one.
func (s *Switchboard) exits() map[string]string {
	m := map[string]string{}
	for _, e := range s.cat.Paths {
		if e.Labels.Exit != "" {
			m[e.ID] = e.Labels.Exit
		}
	}
	return m
}

// serverName is where a path goes, as its row says it; a hosted call has no
// address of its own, so its provider.
func serverName(sp wire.PathSpec) string {
	if sp.Host == "" {
		return sp.Provider
	}
	return fmt.Sprintf("%s:%d", sp.Host, sp.Port)
}

// recentViews returns the last 50 receipts, oldest first.
func (s *Switchboard) recentViews() []ReceiptView {
	n := min(len(s.receipts), 50)
	var out []ReceiptView
	for _, r := range s.receipts[len(s.receipts)-n:] {
		out = append(out, view(r))
	}
	return out
}

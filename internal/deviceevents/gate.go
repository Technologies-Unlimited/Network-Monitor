package deviceevents

import "time"

// Limits are the numbers a gate judges a change by.
type Limits struct {
	// Wait is how long a new value must hold before it counts.
	Wait time.Duration
	// FlapChanges changes within FlapWindow mean the value is bouncing. It has
	// settled once it held for FlapWindow.
	FlapChanges int
	FlapWindow  time.Duration
}

// minReadings is how many readings in a row a change needs, however long they lie
// apart: one missed ping is not an outage.
const minReadings = 2

// held reports whether at is late enough after since. Two readings a cycle apart
// are never exactly a cycle apart, so a little less counts too.
func held(since, at time.Time, wait time.Duration) bool {
	return at.Sub(since) >= wait-min(wait/10, 2*time.Second)
}

type verdict int

const (
	same     verdict = iota
	changed          // the value held long enough: tell it
	bouncing         // it keeps changing: tell that once, then nothing until it settles
	settled          // it kept one value again
)

// gate follows one value that is either good or bad (a device is up or down, a
// reading is within or over its limit) and says when a change of it counts. It is
// the whole state machine; a device has one for its status and one for each limit.
// Its fields are exported for the JSON that keeps it across a restart.
type gate struct {
	// Told is the last value that counted, nil before the first.
	Told *bool `json:",omitempty"`
	// Bad is the value now, read Count times in a row since Since.
	Bad   bool
	Since time.Time
	Count int `json:"-"` // from zero after a restart: the time the monitor was off proves nothing
	// Changes are the recent ones, within the window.
	Changes []time.Time `json:",omitempty"`
	// Bouncing since Began, with Drops turns to bad.
	Bouncing bool      `json:",omitempty"`
	Began    time.Time `json:",omitzero"`
	Drops    int       `json:",omitempty"`
}

// read takes one reading. After changed or settled the caller tells the value, and
// calls tell.
func (g *gate) read(bad bool, at time.Time, limits Limits) verdict {
	first := g.Told == nil && g.Since.IsZero()
	switch {
	case !first && bad != g.Bad:
		g.Bad, g.Since, g.Count = bad, at, 1
		if g.Bouncing {
			if bad {
				g.Drops++
			}
			return same
		}
		g.Changes = append(within(g.Changes, at.Add(-limits.FlapWindow)), at)
		if len(g.Changes) < limits.FlapChanges {
			break
		}
		g.Bouncing, g.Began = true, g.Changes[0]
		// The changes alternate, so every second one was a drop, counted from this one.
		g.Drops = len(g.Changes) / 2
		if bad {
			g.Drops = (len(g.Changes) + 1) / 2
		}
		g.Changes = nil
		return bouncing
	case g.Count == 0: // the first reading, or the first since a restart
		g.Bad, g.Since, g.Count = bad, at, 1
	default:
		g.Count++
	}

	if g.Bouncing {
		if g.Count >= minReadings && held(g.Since, at, limits.FlapWindow) {
			return settled
		}
		return same
	}
	if g.Told == nil && !bad {
		g.tell(false) // good from the start is not news
	}
	if (g.Told == nil || *g.Told != bad) && g.Count >= minReadings && held(g.Since, at, limits.Wait) {
		return changed
	}
	return same
}

// tell records that value counted, and ends the bouncing.
func (g *gate) tell(bad bool) {
	g.Told = &bad
	g.Bouncing, g.Began, g.Drops = false, time.Time{}, 0
}

// pending reports a turn to bad that did not count yet.
func (g *gate) pending() bool {
	return g.Bad && !g.Bouncing && (g.Told == nil || !*g.Told)
}

// within returns the times after start.
func within(times []time.Time, start time.Time) []time.Time {
	for i, t := range times {
		if t.After(start) {
			return times[i:]
		}
	}
	return nil
}

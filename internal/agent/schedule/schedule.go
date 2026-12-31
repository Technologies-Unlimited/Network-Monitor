// Package schedule runs the polls of a collector, each device at its own pace.
package schedule

import (
	"context"
	"sync"
	"time"
)

// tick is how often Every looks for what is due. A package var only so tests can
// shrink it.
var tick = time.Second

// longest caps the interval of a device. ThothOS trusts an "up" for one day at most, so a
// device checked less often than that would read unknown between two checks. The cap keeps
// the gap below a day (ThothOS#1540).
const longest = 12 * time.Hour

// Interval is how often a device is polled that asks for every so many seconds, or for
// nothing (0).
func Interval(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return min(time.Duration(seconds)*time.Second, longest)
}

// Gaps returns the longest usual time between two results of each item that Every polls:
// its interval, and the time it waits for a slot and an answer when no item answers, in
// whole minutes. slowest is how long one poll of an item can take.
func Gaps[K comparable](limit int, intervals, slowest map[K]time.Duration) map[K]time.Duration {
	var all time.Duration
	for _, poll := range slowest {
		all += poll
	}
	gaps := make(map[K]time.Duration, len(intervals))
	for item, interval := range intervals {
		gaps[item] = interval + max(all/time.Duration(limit), slowest[item]).Truncate(time.Minute)
	}
	return gaps
}

// Every polls each of the items at its own interval until ctx ends, and then waits for
// the polls that still run. items is asked at every look, so one that was added, changed
// or removed counts at once; a new one is polled right away. An item is never polled
// twice at the same time, and at most limit of them are.
func Every[K comparable](ctx context.Context, limit int, items func() map[K]time.Duration, poll func(context.Context, K)) {
	var (
		polls   sync.WaitGroup
		mu      sync.Mutex
		running = map[K]bool{}
		began   = map[K]time.Time{}
		slots   = make(chan struct{}, limit)
	)
	defer polls.Wait()

	look := func(now time.Time) {
		current := items()
		for item := range began {
			if _, ok := current[item]; !ok {
				delete(began, item)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for item, interval := range current {
			// Half a tick of slack: a timer that fires a moment early must not cost a whole one.
			if last, polled := began[item]; running[item] || polled && now.Sub(last) < interval-tick/2 {
				continue
			}
			began[item], running[item] = now, true
			polls.Go(func() {
				defer func() {
					mu.Lock()
					delete(running, item)
					mu.Unlock()
				}()
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-slots }()
				poll(ctx, item)
			})
		}
	}

	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for look(time.Now()); ; {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			look(time.Now())
		}
	}
}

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

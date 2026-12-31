package schedule

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type polls struct {
	mu sync.Mutex
	at map[string][]time.Duration
}

func (p *polls) note(item string, since time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.at[item] = append(p.at[item], time.Since(since))
}

func TestEachItemKeepsItsOwnPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		seen := &polls{at: map[string][]time.Duration{}}
		items := map[string]time.Duration{"fast": 5 * time.Second, "slow": 90 * time.Second, "removed": 5 * time.Second}
		var mu sync.Mutex
		ctx, cancel := context.WithCancel(t.Context())
		go Every(ctx, 2, func() map[string]time.Duration {
			mu.Lock()
			defer mu.Unlock()
			now := map[string]time.Duration{}
			for item, interval := range items {
				now[item] = interval
			}
			return now
		}, func(_ context.Context, item string) { seen.note(item, start) })

		time.Sleep(12 * time.Second)
		mu.Lock()
		delete(items, "removed")
		items["added"] = time.Hour
		mu.Unlock()
		time.Sleep(200*time.Second - time.Millisecond)
		cancel()
		synctest.Wait()

		if got := seen.at["slow"]; len(got) != 3 || got[1] != 90*time.Second || got[2] != 180*time.Second {
			t.Errorf("slow was polled at %v, want 0s, 90s and 180s", got)
		}
		if got := len(seen.at["fast"]); got != 43 {
			t.Errorf("fast was polled %d times in 212 seconds, want 43", got)
		}
		if got := len(seen.at["removed"]); got != 3 {
			t.Errorf("a removed item was polled %d times, want 3", got)
		}
		if got := seen.at["added"]; len(got) != 1 || got[0] > 14*time.Second {
			t.Errorf("a new item was polled at %v, want once, at once", got)
		}
	})
}

// A device that does not answer holds up neither the others nor itself.
func TestASlowPollHoldsUpNoOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		seen := &polls{at: map[string][]time.Duration{}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			Every(ctx, 2, func() map[string]time.Duration {
				return map[string]time.Duration{"dead": 5 * time.Second, "alive": 5 * time.Second}
			}, func(_ context.Context, item string) {
				seen.note(item, start)
				if item == "dead" {
					time.Sleep(12 * time.Second)
				}
			})
		}()
		time.Sleep(26 * time.Second)
		cancel()
		<-done
		if got := len(seen.at["alive"]); got != 6 {
			t.Errorf("alive was polled %d times, want 6", got)
		}
		if got := seen.at["dead"]; len(got) != 3 || got[1] < 12*time.Second {
			t.Errorf("dead was polled at %v: it must never run twice at once", got)
		}
	})
}

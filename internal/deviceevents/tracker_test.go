package deviceevents

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// rig is a tracker with a clock of its own: tick pings every device once and moves
// the clock on by one 30 second cycle.
type rig struct {
	t       *testing.T
	db      *gorm.DB
	tracker *Tracker
	clock   time.Time
	company string
	devices []*models.Device
	latency map[string]float64
	loss    map[string]float64
}

const cycle = 30 * time.Second

func newRig(t *testing.T, devices int) *rig {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "test.db")), &gorm.Config{SkipDefaultTransaction: true, Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	if err := db.AutoMigrate(&models.Device{}, &models.Settings{}, &models.DeviceEvent{}, &models.DeviceEventState{}); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, db: db, company: "c1", clock: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), latency: map[string]float64{}, loss: map[string]float64{}}
	for i := range devices {
		d := &models.Device{
			ID: fmt.Sprintf("d%d", i+1), Hostname: fmt.Sprintf("Router %d", i+1), IPAddress: fmt.Sprintf("192.0.2.%d", i+1),
			DeviceType: "router", ICMPEnabled: true,
		}
		if err := db.Create(d).Error; err != nil {
			t.Fatal(err)
		}
		r.devices = append(r.devices, d)
	}
	r.restart()
	return r
}

// restart gives the tracker the memory of a process that just started.
func (r *rig) restart() {
	r.tracker = New(r.db, func() string { return r.company })
	r.tracker.now = func() time.Time { return r.clock }
}

// tick runs cycles in which the named devices do not answer.
func (r *rig) tick(cycles int, down ...string) {
	for range cycles {
		for i, d := range r.devices {
			// The pings of one cycle are never answered at the same instant.
			at := r.clock.Add(time.Duration(i) * 10 * time.Millisecond)
			r.tracker.now = func() time.Time { return at }
			if slices.Contains(down, d.ID) {
				r.tracker.ObserveStatus(d, false, 100)
				continue
			}
			r.tracker.ObserveLatency(d, r.latency[d.ID])
			r.tracker.ObserveStatus(d, true, r.loss[d.ID])
		}
		r.clock = r.clock.Add(cycle)
	}
}

func (r *rig) events() []models.DeviceEvent {
	r.t.Helper()
	var rows []models.DeviceEvent
	if err := r.db.Order("seq").Find(&rows).Error; err != nil {
		r.t.Fatal(err)
	}
	return rows
}

// told fails unless the messages so far are these, written "device kind".
func (r *rig) told(want ...string) []models.DeviceEvent {
	r.t.Helper()
	rows := r.events()
	got := make([]string, len(rows))
	for i := range rows {
		got[i] = rows[i].DeviceID + " " + rows[i].Kind
	}
	if !slices.Equal(got, want) {
		r.t.Fatalf("messages = %q, want %q", got, want)
	}
	return rows
}

func TestAShortDropIsNotTold(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	r.tick(2, "d1") // 30 seconds without an answer
	r.tick(10)
	r.told()
}

func TestOneMissedPingIsNeverAnOutage(t *testing.T) {
	r := newRig(t, 2)
	// The wait is over by the time of the second ping of a slow device, but the first
	// one after it is still the only one that was missed.
	r.tracker.ApplySettings(models.DeviceAlertSettings{WaitSeconds: 1, FlapChanges: 4, FlapMinutes: 10})
	r.tick(5)
	r.tick(1, "d1")
	r.tick(5)
	r.told()
}

func TestALastingDropAndItsReturnAreEachToldOnce(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	began := r.clock
	r.tick(20, "d1")
	rows := r.told("d1 down")
	if e := rows[0]; e.DeviceName != "Router 1" || e.IPAddress != "192.0.2.1" || e.PreviousState != "up" || !e.HappenedAt.Equal(began) || e.CompanyID != "c1" || e.MessageID == "" {
		t.Errorf("down message = %+v, want Router 1 down since %v", e, began)
	}
	r.tick(20)
	rows = r.told("d1 down", "d1 up")
	if rows[1].PreviousState != "down" || rows[1].OrderNumber <= rows[0].OrderNumber || rows[1].MessageID == rows[0].MessageID {
		t.Errorf("up message = %+v after %+v", rows[1], rows[0])
	}
}

func TestADeviceThatNeverAnsweredIsToldDown(t *testing.T) {
	r := newRig(t, 2)
	r.tick(10, "d1")
	if rows := r.told("d1 down"); rows[0].PreviousState != "" {
		t.Errorf("previous state = %q, want none: it was never told before", rows[0].PreviousState)
	}
}

func TestABouncingDeviceIsToldTwiceWithItsDrops(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	began := r.clock
	for range 7 { // seven drops of a minute, a minute apart
		r.tick(2, "d1")
		r.tick(2)
	}
	flapping := r.told("d1 flapping")[0]
	if flapping.Drops != 2 || flapping.PreviousState != "up" || flapping.Since == nil || !flapping.Since.Equal(began) {
		t.Errorf("flapping = %+v, want 2 drops since %v", flapping, began)
	}
	r.tick(17) // 9.5 minutes in one state, with the last two pings of the loop
	r.told("d1 flapping")
	r.tick(5)
	settled := r.told("d1 flapping", "d1 settled")[1]
	if settled.Drops != 7 || settled.State != "up" || settled.PreviousState != "flapping" || !settled.Since.Equal(began) {
		t.Errorf("settled = %+v, want up after 7 drops since %v", settled, began)
	}
	r.tick(20)
	r.told("d1 flapping", "d1 settled")
}

func TestABouncingDeviceThatEndsDownIsToldSo(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	for range 4 {
		r.tick(1, "d1")
		r.tick(1)
	}
	r.tick(40, "d1")
	rows := r.told("d1 flapping", "d1 settled")
	if rows[1].State != "down" || rows[1].Drops != 5 {
		t.Errorf("settled = %+v, want down after 5 drops", rows[1])
	}
	r.tick(5)
	r.told("d1 flapping", "d1 settled", "d1 up")
}

func TestSlowChangesAreNotFlapping(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	for range 3 { // up and down for eight minutes each: never four changes in ten
		r.tick(16, "d1")
		r.tick(16)
	}
	r.told("d1 down", "d1 up", "d1 down", "d1 up", "d1 down", "d1 up")
}

func TestARestartTellsNothingTwice(t *testing.T) {
	r := newRig(t, 3)
	r.tick(5)
	r.tick(10, "d1")
	r.told("d1 down")

	r.restart()
	r.tick(10, "d1")
	r.told("d1 down")

	// Down for half a minute when the monitor stops, still down when it is back. The
	// time it was off proves nothing, so the outage counts from when it is seen again.
	r.tick(1, "d1", "d2")
	r.restart()
	back := r.clock
	r.tick(2, "d1", "d2")
	r.told("d1 down")
	r.tick(1, "d1", "d2")
	if rows := r.told("d1 down", "d2 down"); rows[1].HappenedAt.Before(back) {
		t.Errorf("d2 down since %v, want %v", rows[1].HappenedAt, back)
	}

	// Back while the monitor was off.
	r.restart()
	r.tick(5)
	r.told("d1 down", "d2 down", "d1 up", "d2 up")
}

func TestARestartKeepsCountingTheDrops(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	for i := range 6 {
		r.tick(1, "d1")
		r.tick(1)
		if i%2 == 0 {
			r.restart()
		}
	}
	r.tick(25)
	if rows := r.told("d1 flapping", "d1 settled"); rows[1].Drops != 6 {
		t.Errorf("drops = %d, want 6", rows[1].Drops)
	}
}

func TestEverythingDownAtOnceIsOneMessage(t *testing.T) {
	r := newRig(t, 5)
	r.tick(5)
	all := []string{"d1", "d2", "d3", "d4", "d5"}
	r.tick(20, all...)
	if rows := r.told(" down"); rows[0].DeviceCount != 5 || rows[0].DeviceName != "" {
		t.Errorf("message = %+v, want 5 devices and no name", rows[0])
	}
	r.restart()
	r.tick(3, all...)
	r.told(" down")

	// All but one come back.
	r.tick(20, "d3")
	rows := r.told(" down", " up", "d3 down")
	if rows[1].DeviceCount != 4 {
		t.Errorf("came back = %d, want 4", rows[1].DeviceCount)
	}
}

// TestADeviceBackBeforeTheOthersIsToldDownAgain: it came back bouncing, and settled
// while the devices lost with it stayed away.
func TestADeviceBackBeforeTheOthersIsToldDownAgain(t *testing.T) {
	r := newRig(t, 3)
	r.tick(5)
	r.tick(5, "d1", "d2", "d3")
	for range 3 {
		r.tick(1, "d2", "d3")
		r.tick(1, "d1", "d2", "d3")
	}
	r.tick(25, "d2", "d3")
	r.told(" down", "d1 flapping", "d1 settled")
	r.tick(5, "d1", "d2", "d3")
	r.told(" down", "d1 flapping", "d1 settled", "d1 down")
	r.tick(10, "d3")
	r.told(" down", "d1 flapping", "d1 settled", "d1 down", "d1 up", "d2 up")
}

// TestTheWholeNetworkIsNotAlsoALimitCrossed: the network goes in the middle of a cycle,
// so the first device to miss two pings waits for the other's.
func TestTheWholeNetworkIsNotAlsoALimitCrossed(t *testing.T) {
	r := newRig(t, 2)
	r.tracker.ApplySettings(models.DeviceAlertSettings{WaitSeconds: 30, FlapChanges: 4, FlapMinutes: 10})
	limit := 20.0
	r.tracker.SetPolicies(map[string]Policy{"192.0.2.1": {LossLimitPct: &limit}, "192.0.2.2": {LossLimitPct: &limit}}, 0)
	r.devices[0], r.devices[1] = r.devices[1], r.devices[0] // d2 answers, and then d1 does not
	r.tick(5)
	r.tick(1, "d1")
	r.devices[0], r.devices[1] = r.devices[1], r.devices[0]
	r.tick(5, "d1", "d2")
	r.told(" down")
}

func TestOneOfManyDownIsToldByItself(t *testing.T) {
	r := newRig(t, 5)
	r.tick(5)
	r.tick(20, "d2", "d4")
	r.told("d2 down", "d4 down")
}

func TestAPollingTemplatesTriggerTimeWins(t *testing.T) {
	r := newRig(t, 3)
	r.tracker.SetPolicies(map[string]Policy{"192.0.2.1": {Wait: 5 * time.Minute}}, 2*time.Minute)
	r.tick(5)
	r.tick(4, "d1", "d2") // 1.5 minutes
	r.told()
	r.tick(2, "d1", "d2")
	r.told("d2 down")
	r.tick(6, "d1", "d2")
	r.told("d2 down", "d1 down")
}

func TestALimitIsToldWhenItIsCrossedAndWhenItClears(t *testing.T) {
	r := newRig(t, 2)
	latency, loss := 100.0, 20.0
	r.tracker.SetPolicies(map[string]Policy{"192.0.2.1": {LatencyLimitMs: &latency, LossLimitPct: &loss}}, 0)
	r.tick(5)
	r.latency["d1"] = 340
	r.tick(1) // one slow answer
	r.latency["d1"] = 20
	r.tick(25)
	r.told()
	r.latency["d1"] = 340
	r.tick(10)
	r.latency["d1"] = 100 // at the limit is within it
	r.tick(10)
	rows := r.told("d1 limit_crossed", "d1 limit_cleared")
	if rows[0].Metric != "latencyMs" || rows[0].Value != 340 || rows[0].LimitValue != 100 || rows[1].Value != 100 {
		t.Errorf("limit messages = %+v", rows)
	}
}

// TestACrossedLimitIsNotToldAgainAfterARestart: the first pings after a start come
// before ThothOS has said what the limits are.
func TestACrossedLimitIsNotToldAgainAfterARestart(t *testing.T) {
	r := newRig(t, 2)
	limit := 100.0
	limits := map[string]Policy{"192.0.2.1": {LatencyLimitMs: &limit}}
	r.tracker.SetPolicies(limits, 0)
	r.latency["d1"] = 340
	r.tick(5)
	r.told("d1 limit_crossed")

	r.restart()
	r.tick(1)
	r.tracker.SetPolicies(limits, 0)
	r.tick(10)
	r.told("d1 limit_crossed")
	r.latency["d1"] = 20
	r.tick(5)
	r.told("d1 limit_crossed", "d1 limit_cleared")
}

func TestAnotherCompanyIsToldAfresh(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	r.tick(5, "d1")
	r.company = "" // disconnected: nobody to tell
	r.tick(5)
	r.told("d1 down")
	r.company = "c2"
	r.tick(5, "d1")
	rows := r.told("d1 down", "d1 down")
	if rows[1].CompanyID != "c2" || rows[1].PreviousState != "" || rows[1].OrderNumber <= rows[0].OrderNumber {
		t.Errorf("message for the second company = %+v", rows[1])
	}
}

func TestAChangeThatCannotBeSavedIsFoundAgain(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	if err := r.db.Exec("ALTER TABLE device_events RENAME TO away").Error; err != nil {
		t.Fatal(err)
	}
	r.tick(5, "d1")
	if err := r.db.Exec("ALTER TABLE away RENAME TO device_events").Error; err != nil {
		t.Fatal(err)
	}
	r.tick(5, "d1")
	r.told("d1 down")
}

func TestAnEditedDeviceIsNotToldAgain(t *testing.T) {
	r := newRig(t, 2)
	r.tick(5)
	r.tick(5, "d1")
	r.tracker.Forget("d1")
	r.devices[0].Hostname = "Renamed"
	r.tick(5, "d1")
	r.told("d1 down")
}

func TestAnUpgradedMonitorKnowsWhatTheReportTold(t *testing.T) {
	r := newRig(t, 3)
	for id, state := range map[string]string{"d1": "down", "d2": "up"} {
		if err := r.db.Create(&models.DeviceEventState{DeviceID: id, State: state}).Error; err != nil {
			t.Fatal(err)
		}
	}
	r.tick(10, "d1", "d2")
	if rows := r.told("d2 down"); rows[0].PreviousState != "up" {
		t.Errorf("previous state = %q, want up", rows[0].PreviousState)
	}
	r.tick(10, "d2")
	r.told("d2 down", "d1 up")
}

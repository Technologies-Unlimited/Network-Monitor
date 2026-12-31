package icmp

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

// newPollerTestDB builds a fresh in-memory SQLite DB with the Device schema for
// asserting the poller's status/packet_loss persistence.
func newPollerTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open in-memory db: %v", err)
	}
	if err := db.AutoMigrate(&models.Device{}); err != nil {
		t.Fatalf("migrate Device: %v", err)
	}
	return db
}

func reloadDevice(t *testing.T, db *gorm.DB, id string) models.Device {
	t.Helper()
	var d models.Device
	if err := db.First(&d, "id = ?", id).Error; err != nil {
		t.Fatalf("reload device %s: %v", id, err)
	}
	return d
}

// Each device is pinged at its own interval; one without has the collector's default.
func TestIntervalPerDevice(t *testing.T) {
	c := NewCollector(nil, nil)
	plain := &models.Device{ID: "plain", IPAddress: "10.0.0.1"}
	slow := &models.Device{ID: "slow", IPAddress: "10.0.0.2", ICMPInterval: 300}
	c.AddDevice(plain)
	c.AddDevice(slow)
	if got := c.intervals(); len(got) != 2 || got[plain] != defaultICMPInterval || got[slow] != 5*time.Minute {
		t.Fatalf("intervals = %v", got)
	}
	// An edit takes the place of what was there.
	c.AddDevice(&models.Device{ID: "slow", IPAddress: "10.0.0.2", ICMPInterval: 30})
	if got := c.intervals(); len(got) != 2 || got[slow] != 0 {
		t.Fatalf("intervals after an edit = %v", got)
	}
}

// A device's own timeout is for one answer: the last packet waits for it in full, so an
// answer that is in time never counts as lost.
func TestPingParams(t *testing.T) {
	cases := []struct {
		device  models.Device
		count   int
		timeout time.Duration
	}{
		{models.Device{}, defaultPingCount, defaultPingTimeout},
		{models.Device{PingTimeout: 3}, 4, 6 * time.Second},
		{models.Device{PingCount: 1, PingTimeout: 2}, 1, 2 * time.Second},
		{models.Device{PingCount: 2}, 2, 3 * time.Second},
	}
	for _, tc := range cases {
		if count, timeout := pingParams(&tc.device, time.Second); count != tc.count || timeout != tc.timeout {
			t.Errorf("pingParams(%d, %d) = (%d, %s), want (%d, %s)",
				tc.device.PingCount, tc.device.PingTimeout, count, timeout, tc.count, tc.timeout)
		}
	}
}

func TestAddRemoveDeviceCount(t *testing.T) {
	c := NewCollector(nil, nil)
	if c.GetDeviceCount() != 0 {
		t.Fatalf("fresh collector has %d devices", c.GetDeviceCount())
	}

	c.AddDevice(&models.Device{ID: "d1", Hostname: "h1", IPAddress: "10.0.0.1"})
	c.AddDevice(&models.Device{ID: "d2", Hostname: "h2", IPAddress: "10.0.0.2"})
	if c.GetDeviceCount() != 2 {
		t.Fatalf("after 2 adds count=%d", c.GetDeviceCount())
	}

	// Re-adding the same ID must not double-count.
	c.AddDevice(&models.Device{ID: "d1", Hostname: "h1b", IPAddress: "10.0.0.9"})
	if c.GetDeviceCount() != 2 {
		t.Fatalf("re-add same id changed count to %d", c.GetDeviceCount())
	}

	c.RemoveDevice("d1")
	if c.GetDeviceCount() != 1 {
		t.Fatalf("after remove count=%d", c.GetDeviceCount())
	}
	c.RemoveDevice("does-not-exist") // no-op, no panic
	if c.GetDeviceCount() != 1 {
		t.Fatalf("remove of missing id changed count to %d", c.GetDeviceCount())
	}
}

// TestLossToStatus pins the packet-loss up/down decision. The old poller used a
// binary PacketsRecv>0 (so 75% loss read fully "up"); now up/down is derived
// from the loss threshold, and 100% loss is always down.
func TestLossToStatus(t *testing.T) {
	cases := []struct {
		loss, threshold float64
		want            string
	}{
		{0, 100, "up"},
		{75, 100, "up"},    // partial loss under a 100 threshold is up-but-degraded
		{100, 100, "down"}, // total loss is always down
		{25, 25, "down"},   // at threshold = down
		{24, 25, "up"},
		{50, 25, "down"}, // above a tightened threshold = down
		{0, 25, "up"},
	}
	for _, tc := range cases {
		if got := lossToStatus(tc.loss, tc.threshold); got != tc.want {
			t.Errorf("lossToStatus(%.0f, %.0f)=%q want %q", tc.loss, tc.threshold, got, tc.want)
		}
	}
}

// Two devices that lose the same share of their packets: one is down by its own limit.
func TestLossLimitPerDevice(t *testing.T) {
	db := newPollerTestDB(t)
	c := NewCollector(nil, db)
	for _, tc := range []struct {
		id    string
		limit float64
		want  string
	}{{"no-limit", 0, "up"}, {"strict", 25, "down"}, {"lax", 80, "up"}, {"out-of-range", 150, "up"}} {
		device := &models.Device{ID: tc.id, CompanyID: "c1", Hostname: tc.id, IPAddress: "10.0.0.1", LossLimit: tc.limit}
		if err := db.Create(device).Error; err != nil {
			t.Fatal(err)
		}
		c.recordLossAndStatus(device, 50)
		if got := reloadDevice(t, db, tc.id).Status; got != tc.want {
			t.Errorf("%s: status %q at 50%% loss, want %q", tc.id, got, tc.want)
		}
	}
}

func TestIsPrivilegeError(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{"", false},
		{"operation not permitted", true},
		{"socket: permission denied", true},
		{"listen ip4:icmp 127.0.0.1: socket: operation not permitted", true},
		{"connect: network unreachable", false},
		{"context deadline exceeded", false},
	}
	for _, tc := range cases {
		var err error
		if tc.msg != "" {
			err = errors.New(tc.msg)
		}
		if got := isPrivilegeError(err); got != tc.want {
			t.Errorf("isPrivilegeError(%q)=%v want %v", tc.msg, got, tc.want)
		}
	}
}

// TestRawSocketHealthState covers the collector's persistent-health surface used
// by the API /health handler.
func TestRawSocketHealthState(t *testing.T) {
	c := NewCollector(nil, nil)
	if !c.RawSocketAvailable() || c.HealthError() != nil {
		t.Fatalf("fresh collector should be healthy: avail=%v err=%v", c.RawSocketAvailable(), c.HealthError())
	}

	want := errors.New("ICMP raw socket unavailable (operation not permitted)")
	c.setRawSocketErr(want)
	if c.RawSocketAvailable() {
		t.Errorf("RawSocketAvailable=true after setRawSocketErr")
	}
	if c.HealthError() != want {
		t.Errorf("HealthError=%v want %v", c.HealthError(), want)
	}
	if !c.rawSocketUnavailable() {
		t.Errorf("rawSocketUnavailable=false after setRawSocketErr")
	}
}

// TestCheckPrivilegeRecordsHealthError proves the REAL detection path (not just
// the direct setter): checkPrivilege records a PERSISTENT health error when the
// raw-socket probe fails with a permission-class error, leaves the collector
// healthy on a non-permission glitch, and healthy on success. This is fix 3's
// "detect the privilege failure and surface it" — the old code warned once and
// then flipped every device to a false "down".
func TestCheckPrivilegeRecordsHealthError(t *testing.T) {
	origProbe := privilegeProbe
	t.Cleanup(func() { privilegeProbe = origProbe })

	// Permission-class failure => persistent health error, raw socket unavailable.
	privilegeProbe = func() error {
		return errors.New("listen ip4:icmp 127.0.0.1: socket: operation not permitted")
	}
	c := NewCollector(nil, nil)
	c.checkPrivilege()
	if c.RawSocketAvailable() {
		t.Errorf("RawSocketAvailable=true after a permission-class probe failure")
	}
	if err := c.HealthError(); err == nil {
		t.Fatalf("HealthError=nil after a permission-class probe failure; want a persistent error")
	}

	// A non-permission probe glitch must NOT be recorded as unhealthy (it would
	// otherwise suppress real down-recording for a genuine outage).
	privilegeProbe = func() error { return errors.New("connect: network unreachable") }
	c2 := NewCollector(nil, nil)
	c2.checkPrivilege()
	if !c2.RawSocketAvailable() || c2.HealthError() != nil {
		t.Errorf("non-permission probe error wrongly recorded unhealthy: avail=%v err=%v",
			c2.RawSocketAvailable(), c2.HealthError())
	}

	// A successful probe leaves the collector healthy.
	privilegeProbe = func() error { return nil }
	c3 := NewCollector(nil, nil)
	c3.checkPrivilege()
	if !c3.RawSocketAvailable() || c3.HealthError() != nil {
		t.Errorf("healthy probe recorded an error: avail=%v err=%v", c3.RawSocketAvailable(), c3.HealthError())
	}
}

// TestRecordLossAndStatusPersists proves packet loss is recorded to the device
// row and up/down is threshold-derived. This is the DB-side of "packet loss is
// real data".
func TestRecordLossAndStatusPersists(t *testing.T) {
	db := newPollerTestDB(t)
	c := NewCollector(nil, db) // nil metrics is fine — recordLossAndStatus guards it

	// Degraded-but-up: 10% loss under a 25 threshold stays up, loss recorded.
	up := &models.Device{ID: "d-up", Hostname: "h-up", IPAddress: "10.0.0.1", LossLimit: 25}
	if err := db.Create(up).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	c.recordLossAndStatus(up, 10)
	got := reloadDevice(t, db, "d-up")
	if got.Status != "up" {
		t.Errorf("status=%q want up (10%% loss under 25 threshold)", got.Status)
	}
	if got.PacketLoss != 10 {
		t.Errorf("packet_loss=%v want 10 (loss must be recorded, not discarded)", got.PacketLoss)
	}
	if got.LastSeen == nil {
		t.Errorf("last_seen not stamped on an up device")
	}

	// Over threshold: 50% loss under a 25 threshold is down.
	down := &models.Device{ID: "d-down", Hostname: "h-down", IPAddress: "10.0.0.2", LossLimit: 25}
	if err := db.Create(down).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	c.recordLossAndStatus(down, 50)
	got = reloadDevice(t, db, "d-down")
	if got.Status != "down" {
		t.Errorf("status=%q want down (50%% loss over 25 threshold)", got.Status)
	}
	if got.PacketLoss != 50 {
		t.Errorf("packet_loss=%v want 50", got.PacketLoss)
	}
}

// TestRecordDownSuppressedWhenRawSocketUnavailable proves fix 3's "not silent
// all-down": when the raw socket is known-unavailable, recordDown records
// NOTHING (leaves the device unknown) instead of flipping it to a false down.
func TestRecordDownSuppressedWhenRawSocketUnavailable(t *testing.T) {
	db := newPollerTestDB(t)
	c := NewCollector(nil, db)

	dev := &models.Device{ID: "d-priv", Hostname: "h", IPAddress: "10.0.0.9", Status: "unknown"}
	if err := db.Create(dev).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}

	// Healthy collector: a down IS recorded.
	c.recordDown(dev)
	if got := reloadDevice(t, db, "d-priv"); got.Status != "down" {
		t.Fatalf("healthy collector: status=%q want down", got.Status)
	}

	// Reset and mark the raw socket unavailable: recordDown must NOT overwrite
	// the status (stays as-is, "unknown" here) — no false all-down.
	db.Model(&models.Device{}).Where("id = ?", "d-priv").Update("status", "unknown")
	c.setRawSocketErr(errors.New("operation not permitted"))
	c.recordDown(dev)
	if got := reloadDevice(t, db, "d-priv"); got.Status != "unknown" {
		t.Errorf("privilege-down suppression failed: status=%q want unknown (not a false down)", got.Status)
	}
}

// TestRttMillisPreservesSubMillisecond pins the fractional-latency fix: a real
// sub-millisecond LAN RTT must NOT be recorded as 0ms (the old
// Duration.Milliseconds() truncation), so latency metrics and sub-1ms alert
// thresholds stay meaningful.
func TestRttMillisPreservesSubMillisecond(t *testing.T) {
	cases := []struct {
		name string
		rtt  time.Duration
		want float64
	}{
		{"400us", 400 * time.Microsecond, 0.4},
		{"900us", 900 * time.Microsecond, 0.9},
		{"1500us", 1500 * time.Microsecond, 1.5},
		{"12ms", 12 * time.Millisecond, 12.0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rttMillis(tc.rtt)
			if got != tc.want {
				t.Errorf("rttMillis(%v)=%v want %v", tc.rtt, got, tc.want)
			}
			// Guard against a regression to integer truncation.
			if tc.rtt < time.Millisecond && got == 0 {
				t.Errorf("sub-millisecond RTT %v truncated to 0ms", tc.rtt)
			}
		})
	}
}

// TestAResultForARemovedDeviceIsDropped: a ping still running when its device is
// removed or edited must not bring back the sample that was just forgotten.
func TestAResultForARemovedDeviceIsDropped(t *testing.T) {
	c := NewCollector(icmpLeakReg, newPollerTestDB(t))
	for _, address := range []string{"127.0.0.1", "no such name"} {
		c.pollDevice(context.Background(), &models.Device{ID: "gone", Hostname: "gone", IPAddress: address, PingCount: 1, PingTimeout: 1})
		if _, ok := icmpLeakReg.StatusSampledAt("gone", address); ok {
			t.Errorf("a removed device at %q got a status sample", address)
		}
	}
}

// TestPollGaps covers what the results reporter tells ThothOS about the time between
// two checks of a device.
func TestPollGaps(t *testing.T) {
	for name, tc := range map[string]struct {
		interval, timeout, devices int
		want                       time.Duration
	}{
		"the default":                   {0, 0, 1, time.Minute},
		"a faster device":               {10, 0, 1, 10 * time.Second},
		"a slower device":               {3600, 0, 1, time.Hour},
		"1,000 devices, 5 seconds each": {0, 0, 1000, time.Minute},
		"1,500 devices, a minute each":  {0, 57, 1500, 16 * time.Minute},
		"a device set to two days":      {48 * 3600, 0, 1, 12 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			c := NewCollector(nil, nil)
			for i := range tc.devices {
				c.AddDevice(&models.Device{ID: strconv.Itoa(i), ICMPInterval: tc.interval, PingTimeout: tc.timeout})
			}
			if got := c.PollGaps()["0"]; got != tc.want {
				t.Errorf("PollGaps = %s, want %s", got, tc.want)
			}
		})
	}
}

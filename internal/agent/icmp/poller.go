package icmp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/agent/schedule"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/metrics"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	probing "github.com/prometheus-community/pro-bing"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// Default poll parameters, for a device that has none of its own.
const (
	defaultICMPInterval = 60 * time.Second
	defaultPingCount    = 4
	defaultPingTimeout  = 5 * time.Second
	// defaultLossThreshold is the packet-loss percentage at or above which a
	// device is considered DOWN. The default of 100 preserves the historical
	// "any packet received = up" semantics (only total loss is down) while
	// still RECORDING partial loss; the ThothOS ping template that lists a device
	// can lower it (e.g. 25) to make a degraded link alert.
	defaultLossThreshold = 100.0
	// maxConcurrentPings bounds the pings in flight (avoid overwhelming the network).
	maxConcurrentPings = 100
)

// Collector handles ICMP ping polling for devices
type Collector struct {
	metrics *metrics.Registry
	db      *gorm.DB
	devices map[string]*models.Device
	mu      sync.RWMutex

	// observer is told every ping result; nil in tests that need none. Set once,
	// before Start.
	observer Observer

	// Raw-socket privilege health. On an unprivileged Linux/container install
	// every ping fails; instead of silently flipping every device to "down"
	// (a false all-down alert storm indistinguishable from a real outage), the
	// collector records the failure ONCE as a persistent health error surfaced
	// on the API, and leaves devices UNKNOWN rather than falsely down.
	healthMu      sync.RWMutex
	rawSocketErr  error
	privCheckOnce sync.Once
}

// Observer follows the ping results of each device: internal/deviceevents finds the
// changes ThothOS is told about.
type Observer interface {
	// ObserveLatency is called for a ping that was answered, just before ObserveStatus.
	ObserveLatency(device *models.Device, latencyMs float64)
	ObserveStatus(device *models.Device, up bool, lossPct float64)
	// Forget is called when a device is no longer pinged.
	Forget(deviceID string)
}

// SetObserver wires the observer. Call it before Start and before devices are added.
func (c *Collector) SetObserver(o Observer) {
	c.observer = o
}

// NewCollector creates a new ICMP collector
func NewCollector(registry *metrics.Registry, db *gorm.DB) *Collector {
	return &Collector{
		metrics: registry,
		db:      db,
		devices: make(map[string]*models.Device),
	}
}

// AddDevice adds a device to monitor
func (c *Collector) AddDevice(device *models.Device) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.devices[device.ID] = device
	log.Info().Str("device", device.Hostname).Str("ip", device.IPAddress).Msg("Added device to ICMP monitoring")
}

// RemoveDevice removes a device from monitoring
func (c *Collector) RemoveDevice(deviceID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if device, exists := c.devices[deviceID]; exists {
		log.Info().Str("device", device.Hostname).Msg("Removed device from ICMP monitoring")
		delete(c.devices, deviceID)
		// Drain the device's Prometheus series so /metrics (and RSS) don't retain
		// orphaned children for a device we no longer poll. Without this a removed
		// or edited device leaks its status/latency/loss series forever.
		if c.metrics != nil {
			c.metrics.ForgetDevice(deviceID)
		}
		if c.observer != nil {
			c.observer.Forget(deviceID)
		}
	}
}

// lossToStatus maps a packet-loss percentage to an up/down status given the
// down-threshold. loss >= threshold is DOWN; anything below is UP (a device
// dropping some but not threshold-many packets is up-but-degraded, and its real
// loss is still recorded on the gauge and device row).
func lossToStatus(loss, threshold float64) string {
	if loss >= threshold {
		return "down"
	}
	return "up"
}

// monitored reports whether device is still the one registered under its ID. One
// that was removed or edited while its ping ran is not, and its result is dropped.
func (c *Collector) monitored(device *models.Device) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.devices[device.ID] == device
}

// isPrivilegeError reports whether err looks like a raw-socket privilege denial
// (unprivileged Linux/container). Only these suppress false-down recording and
// raise the persistent health error — a transient/other probe error must not.
func isPrivilegeError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "operation not permitted"),
		strings.Contains(msg, "permission denied"),
		strings.Contains(msg, "not permitted"),
		strings.Contains(msg, "socket: permission"):
		return true
	}
	return false
}

// setRawSocketErr records (or clears) the persistent raw-socket health error.
func (c *Collector) setRawSocketErr(err error) {
	c.healthMu.Lock()
	c.rawSocketErr = err
	c.healthMu.Unlock()
}

// HealthError returns the persistent collector health error (nil when healthy).
// A non-nil value means raw-socket ICMP is unavailable and devices are being
// reported UNKNOWN rather than falsely down; the API surfaces this to operators.
func (c *Collector) HealthError() error {
	c.healthMu.RLock()
	defer c.healthMu.RUnlock()
	return c.rawSocketErr
}

// RawSocketAvailable reports whether the raw ICMP socket is usable.
func (c *Collector) RawSocketAvailable() bool {
	return c.HealthError() == nil
}

// rawSocketUnavailable is the internal predicate used to suppress false-down
// recording when the privilege probe flagged a raw-socket denial.
func (c *Collector) rawSocketUnavailable() bool {
	return c.HealthError() != nil
}

// Start polls the devices, each at its own interval, until ctx ends.
//
// Probes the local raw-socket privilege once at startup. If the platform
// can't open the right socket type, the collector logs loudly and continues
// (every ping will still fail; the operator at least knows why).
func (c *Collector) Start(ctx context.Context) {
	c.checkPrivilege()

	log.Info().Msg("ICMP collector started")
	schedule.Every(ctx, maxConcurrentPings, c.intervals, c.pollDevice)
	log.Info().Msg("ICMP collector stopped")
}

// intervals is how often each device is pinged.
func (c *Collector) intervals() map[*models.Device]time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	intervals := make(map[*models.Device]time.Duration, len(c.devices))
	for _, device := range c.devices {
		intervals[device] = schedule.Interval(device.ICMPInterval, defaultICMPInterval)
	}
	return intervals
}

// PollGaps returns, by device ID, the longest usual time between two pings of a device.
func (c *Collector) PollGaps() map[string]time.Duration {
	intervals := c.intervals()
	slowest := make(map[*models.Device]time.Duration, len(intervals))
	for device := range intervals {
		_, slowest[device] = pingParams(device, time.Second)
	}
	gaps := make(map[string]time.Duration, len(intervals))
	for device, gap := range schedule.Gaps(maxConcurrentPings, intervals, slowest) {
		gaps[device.ID] = gap
	}
	return gaps
}

// checkPrivilege verifies (once) that pro-bing can run a privileged pinger
// against the loopback address. If it fails with a permission-class error the
// collector records a PERSISTENT health error (surfaced via HealthError() on the
// API) rather than the old warn-once-and-continue that then flipped every device
// to a false "down". probePrivilege is the pure, testable core.
func (c *Collector) checkPrivilege() {
	c.privCheckOnce.Do(func() {
		if err := privilegeProbe(); err != nil {
			if isPrivilegeError(err) {
				c.setRawSocketErr(fmt.Errorf(
					"ICMP raw socket unavailable (%w); devices report UNKNOWN, not down, until the process gets CAP_NET_RAW (Linux) or admin (Windows); surfaced on /health",
					err))
				log.Error().Err(err).Msg("ICMP raw socket unavailable; devices will report UNKNOWN (not down) until privilege is granted")
			} else {
				// Non-permission probe glitch: log, but do NOT claim a
				// privilege problem or suppress real down-recording.
				log.Warn().Err(err).Msg("ICMP privilege probe: non-permission error")
			}
			return
		}
		log.Info().Msg("ICMP privilege probe: raw socket OK")
	})
}

// privilegeProbe is the seam checkPrivilege runs to detect a raw-socket
// privilege denial. It is a package var so tests can simulate an unprivileged
// Linux/container host — the real probe succeeds on the Windows dev/CI box
// (raw ICMP sockets are permitted without elevation there), so the
// permission-denied recording path is otherwise unreachable in a test.
var privilegeProbe = probePrivilege

// probePrivilege runs a single loopback ping with a privileged raw socket and
// returns the resulting error (nil when the socket is usable).
func probePrivilege() error {
	probe, err := probing.NewPinger("127.0.0.1")
	if err != nil {
		return err
	}
	probe.SetPrivileged(true)
	probe.Count = 1
	probe.Timeout = 500 * time.Millisecond
	return probe.Run()
}

// pollDevice performs a single ping to a device, records its packet loss, and
// derives up/down from the loss threshold (not the old binary "any packet = up").
func (c *Collector) pollDevice(ctx context.Context, device *models.Device) {
	pinger, err := probing.NewPinger(device.IPAddress)
	if err != nil {
		// A name lookup can take seconds: the device may be gone, or we may be stopping.
		if ctx.Err() != nil || !c.monitored(device) {
			return
		}
		log.Error().Err(err).Str("device", device.Hostname).Msg("Failed to create pinger")
		c.metrics.RecordPingFailure(device.ID, device.IPAddress)
		c.recordDown(device)
		return
	}

	// Windows requires SetPrivileged(true) to avoid socket errors
	// Despite the name, this works on Windows 10 without admin privileges
	pinger.SetPrivileged(true)
	pinger.Count, pinger.Timeout = pingParams(device, pinger.Interval)

	startTime := time.Now()
	// RunWithContext returns when the ping completes OR ctx is cancelled,
	// so a shutdown doesn't have to wait the full 5s timeout per device.
	err = pinger.RunWithContext(ctx)
	duration := time.Since(startTime)
	if err != nil && ctx.Err() != nil {
		// Cancelled mid-ping; don't spam metrics with a fake "down".
		return
	}
	if !c.monitored(device) {
		return
	}

	if err != nil {
		log.Error().Err(err).Str("device", device.Hostname).Msg("Ping failed")
		c.metrics.RecordPingFailure(device.ID, device.IPAddress)
		c.recordDown(device)
		return
	}

	stats := pinger.Statistics()
	loss := stats.PacketLoss // percentage 0-100

	if stats.PacketsRecv > 0 {
		// Use fractional milliseconds: Duration.Milliseconds() truncates to a
		// whole number, so sub-millisecond LAN RTTs (0.2-0.9ms) would record and
		// alert as 0ms. rttMillis preserves the fractional precision end to end.
		latency := rttMillis(stats.AvgRtt)
		log.Debug().
			Str("device", device.Hostname).
			Str("ip", device.IPAddress).
			Float64("latency_ms", latency).
			Float64("packet_loss", loss).
			Msg("Ping completed")

		c.metrics.RecordPingSuccess(device.ID, device.IPAddress, latency)
		if c.observer != nil {
			c.observer.ObserveLatency(device, latency)
		}
	} else {
		log.Warn().
			Str("device", device.Hostname).
			Dur("duration", duration).
			Float64("packet_loss", loss).
			Msg("Ping timeout (100% loss)")

		c.metrics.RecordPingFailure(device.ID, device.IPAddress)
		loss = 100
	}

	c.recordLossAndStatus(device, loss)
}

// pingParams is how many packets one ping of a device sends, one each interval, and how
// long all of it may take. A timeout of the device's own is for one answer: the last
// packet gets it in full too, or it would count as lost.
func pingParams(device *models.Device, interval time.Duration) (count int, timeout time.Duration) {
	count = defaultPingCount
	if device.PingCount > 0 {
		count = device.PingCount
	}
	answer := defaultPingTimeout - (defaultPingCount-1)*interval
	if device.PingTimeout > 0 {
		answer = time.Duration(device.PingTimeout) * time.Second
	}
	return count, time.Duration(count-1)*interval + answer
}

// rttMillis converts a round-trip duration to fractional milliseconds. Unlike
// time.Duration.Milliseconds() (which truncates to an integer and reports a real
// 0.4ms LAN latency as 0), it preserves sub-millisecond precision, so the ping
// latency metric and any latency-threshold alert see the true value.
func rttMillis(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

// recordDown records a device as fully lost (100% loss). If the raw socket is
// known-unavailable (a privilege failure), it records NOTHING for status/loss —
// leaving the device UNKNOWN — because with no raw socket we cannot measure any
// device, and emitting "down" for the whole fleet is a false all-down storm. The
// persistent HealthError() surfaces the real cause instead.
func (c *Collector) recordDown(device *models.Device) {
	if c.rawSocketUnavailable() {
		return
	}
	c.recordLossAndStatus(device, 100)
}

// recordLossAndStatus writes the packet-loss gauge, derives up/down from the
// loss threshold, records the status gauge, and persists status + packet_loss to
// the device row.
func (c *Collector) recordLossAndStatus(device *models.Device, loss float64) {
	if loss < 0 {
		loss = 0
	}
	if loss > 100 {
		loss = 100
	}

	threshold := defaultLossThreshold
	if device.LossLimit > 0 {
		threshold = min(device.LossLimit, 100)
	}
	status := lossToStatus(loss, threshold)

	if c.metrics != nil {
		c.metrics.RecordPacketLoss(device.ID, device.IPAddress, loss)
		var statusVal float64
		if status == "up" {
			statusVal = 1
		}
		c.metrics.RecordDeviceStatus(device.ID, device.IPAddress, statusVal)
	}

	if c.observer != nil {
		c.observer.ObserveStatus(device, status == "up", loss)
	}

	if c.db == nil {
		return
	}
	updates := map[string]interface{}{
		"status":      status,
		"packet_loss": loss,
	}
	if status == "up" {
		updates["last_seen"] = time.Now()
	}
	// A dropped write here means the device's up/down status silently never
	// changes in the UI even though polling detected a transition — log it so
	// the stale status is diagnosable.
	if err := c.db.Model(&models.Device{}).Where("id = ?", device.ID).Updates(updates).Error; err != nil {
		log.Error().Err(err).Str("device", device.Hostname).Str("status", status).Msg("Failed to persist ICMP poll status/packet_loss")
	}
}

// GetDeviceCount returns the number of monitored devices
func (c *Collector) GetDeviceCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.devices)
}

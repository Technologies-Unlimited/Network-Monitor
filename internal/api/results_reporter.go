package api

import (
	"context"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/safego"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// resultsReportInterval is how often the results reporter batches the current
// device states and reports them to ThothOS. The shipped design batches every
// 30-60s; 30s keeps the SaaS dashboard's device liveness reasonably fresh. It is
// a package var only so tests can shrink it; production leaves it at 30s.
var resultsReportInterval = 30 * time.Second

// maxBufferedResults bounds the reporter's carry-forward buffer so a prolonged
// ThothOS outage can never grow it without limit. When a report send fails, the
// batch is carried forward to the next tick; if the buffer would exceed this
// many results, the OLDEST entries are dropped. ~10k is far above any realistic
// single-proxy device count, so it only ever trims during a long outage.
const maxBufferedResults = 10000

// minCheckAge and maxCheckAge bound how old a device's last check may be for the
// device to still be reported (see checkTooOld). ThothOS stops trusting an "up"
// after 15 minutes at the earliest and one day at the latest; both bounds stay
// below that, so a device ThothOS has set to unknown is never reported up again
// from the same old check.
const (
	minCheckAge = 5 * time.Minute
	maxCheckAge = 23 * time.Hour
)

// checkTooOld reports whether the check behind a result no longer says how the
// device is now: two polls are missing. ThothOS waits for three.
func checkTooOld(res thothos.MonitoringResult) bool {
	checkedAt, err := time.Parse(time.RFC3339, res.CheckedAt)
	if err != nil {
		return true
	}
	pollGap := time.Duration(res.PollIntervalSeconds) * time.Second
	age := time.Since(checkedAt)
	// A check from the future was stamped before the clock was set back. ThothOS
	// would store it as made just now, on every report until the clock catches up.
	return age < -time.Minute || age > min(max(2*pollGap, minCheckAge), maxCheckAge)
}

// DeviceSampleSource is the subset of the metrics querier the results reporter
// needs to read a device's latest ICMP sample. It is an interface (not the
// concrete *metrics.LocalQuerier) so the reporter is decoupled from the metrics
// package and trivially stubbable in tests. A non-nil error from DeviceStatus
// means the device has NO real sample this process lifetime (never polled) — the
// reporter treats that as "unknown" and does NOT report the device (never as a
// false "down").
type DeviceSampleSource interface {
	DeviceStatus(deviceID, ipAddress string) (float64, error)
	PingLatency(deviceID, ipAddress string) (float64, error)
	PacketLoss(deviceID, ipAddress string) (float64, error)
	StatusSampledAt(deviceID, ipAddress string) (time.Time, error)
}

var (
	sampleSourceMu sync.RWMutex
	sampleSource   DeviceSampleSource
)

// SetSampleSource wires the live metrics querier into the API package so the
// results reporter can read per-device status/latency/loss. Called once from
// main.go after the metrics registry is built, following the same package-hook
// pattern as SetCollectors / SetAlertEngine / SetMetricsHandler.
func SetSampleSource(src DeviceSampleSource) {
	sampleSourceMu.Lock()
	defer sampleSourceMu.Unlock()
	sampleSource = src
}

// getSampleSource returns the wired metrics querier, or nil if none is wired
// (e.g. unit tests that don't run the collectors). A nil source makes the
// reporter a no-op rather than a crash.
func getSampleSource() DeviceSampleSource {
	sampleSourceMu.RLock()
	defer sampleSourceMu.RUnlock()
	return sampleSource
}

// resultsClient is the subset of *thothos.Client the reporter calls. An interface
// so tests can drive carry-forward/bounded behavior with a stub that fails or
// counts calls, without an HTTP round-trip. *thothos.Client satisfies it.
type resultsClient interface {
	ReportMonitoringResults(proxyName string, results []thothos.MonitoringResult) (*thothos.MonitoringReportResult, error)
}

// resultsReporter batches current device monitoring states and reports them to
// ThothOS on a fixed cadence. On a failed send it carries the batch forward
// (bounded) rather than dropping the data or replaying at the transport layer.
type resultsReporter struct {
	client    resultsClient
	db        *gorm.DB
	src       DeviceSampleSource
	proxyName string
	maxBuffer int

	// pending is the carry-forward buffer: results not yet acknowledged by a
	// successful send. Deduped by (deviceName, ipAddress) so a long outage keeps
	// the freshest state per device rather than a growing pile of stale dupes,
	// and hard-capped at maxBuffer (oldest dropped).
	pending []thothos.MonitoringResult
	// leftOut is how many devices the last report left out for want of a recent
	// check, so the log says it when the number changes and not every tick.
	leftOut int
}

// runResultsReporter runs the reporter loop until ctx is cancelled
// (disconnect/logout/shutdown stops it cleanly). It lives in the ThothOS session
// alongside the heartbeat and config-sync loops, so it shares their lifecycle —
// it only runs while a live session owns a cancelable context.
func runResultsReporter(ctx context.Context, cfg ThothOSSessionConfig) {
	reporter := &resultsReporter{
		client:    cfg.Client,
		db:        cfg.DB,
		proxyName: cfg.ProxyName,
		maxBuffer: maxBufferedResults,
	}

	log.Info().Dur("interval", resultsReportInterval).Msg("ThothOS results reporter started")

	ticker := time.NewTicker(resultsReportInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("ThothOS results reporter stopped")
			return
		case <-ticker.C:
			// Read each time: the boot path starts this session before main.go wires the
			// source, and a source read once at the start stayed nil until a reconnect.
			reporter.src = getSampleSource()
			reporter.reportOnce()
		}
	}
}

// reportOnce collects the current device states, merges them into the pending
// buffer, and attempts a single-shot report. On success the buffer is cleared;
// on failure it is retained (carried forward) so no observed state is lost.
func (r *resultsReporter) reportOnce() {
	snapshot := collectDeviceResults(r.db, r.src)
	r.enqueue(snapshot)
	// A device whose checks stopped is left out, like one that was never polled, and
	// ThothOS then turns its "up" into unknown (a "down" stays, with the time of its
	// check). That goes for a carried result as well.
	collected := len(r.pending)
	r.pending = slices.DeleteFunc(r.pending, checkTooOld)
	if leftOut := collected - len(r.pending); leftOut != r.leftOut {
		if leftOut > 0 {
			log.Warn().Int("devices", leftOut).Msg("Devices left out of the ThothOS report because they are no longer being checked")
		} else {
			log.Info().Msg("No device is left out of the ThothOS report any more")
		}
		r.leftOut = leftOut
	}

	if len(r.pending) == 0 {
		return
	}

	if _, err := r.client.ReportMonitoringResults(r.proxyName, r.pending); err != nil {
		log.Warn().
			Err(err).
			Int("buffered", len(r.pending)).
			Msg("Failed to report monitoring results to ThothOS; carrying batch forward")
		return
	}

	// Acknowledged — clear the buffer (keep the backing array).
	r.pending = r.pending[:0]
}

// enqueue merges a fresh snapshot into the pending buffer. Entries are deduped by
// (deviceName, ipAddress) so a newer sample supersedes a carried one in place,
// keeping the buffer ~device-count sized and always carrying the freshest state.
// Beyond maxBuffer distinct devices the OLDEST entries are dropped.
func (r *resultsReporter) enqueue(snapshot []thothos.MonitoringResult) {
	if len(snapshot) == 0 {
		return
	}

	index := make(map[string]int, len(r.pending)+len(snapshot))
	for i, res := range r.pending {
		index[resultKey(res)] = i
	}
	for _, res := range snapshot {
		key := resultKey(res)
		if i, ok := index[key]; ok {
			r.pending[i] = res
			continue
		}
		index[key] = len(r.pending)
		r.pending = append(r.pending, res)
	}

	if r.maxBuffer > 0 && len(r.pending) > r.maxBuffer {
		drop := len(r.pending) - r.maxBuffer
		// Reslice into a fresh backing array so the dropped prefix is not aliased.
		r.pending = append([]thothos.MonitoringResult(nil), r.pending[drop:]...)
	}
}

// resultKey is the dedupe identity of a result, matching ThothOS's upsert key
// (companyId is implicit — one proxy, one tenant): device name + IP.
func resultKey(res thothos.MonitoringResult) string {
	return res.DeviceName + "\x00" + res.IPAddress
}

// collectDeviceResults builds the current monitoring-results snapshot from the
// device inventory (DB) joined with the live metrics samples (src). Only devices
// with a REAL status sample this process lifetime are included — a never-polled
// device is "unknown" and is skipped, never reported as down. Returns nil when
// there is nothing to report (no DB, no source, or no sampled devices).
//
// CheckedAt is the time of the CHECK, not of this report (ThothOS#1540). Reports go
// out more often than devices are pinged, and they keep going out when pinging
// stops: stamping the report time made an old "up" look freshly checked forever.
func collectDeviceResults(db *gorm.DB, src DeviceSampleSource) []thothos.MonitoringResult {
	if db == nil || src == nil {
		return nil
	}

	var devices []models.Device
	if err := db.Find(&devices).Error; err != nil {
		log.Error().Err(err).Msg("Results reporter: failed to load devices")
		return nil
	}

	gaps := pollGaps()
	results := make([]thothos.MonitoringResult, 0, len(devices))

	for i := range devices {
		device := &devices[i]
		// ThothOS needs a name and an IP address, and refuses the whole batch for one
		// device without: one watched by its host name stays on this monitor.
		if device.Hostname == "" || net.ParseIP(device.IPAddress) == nil {
			continue
		}

		// The time is read BEFORE the status: a check that lands between the two
		// reads then goes out under the older time and is corrected by the next
		// report. The other order could stamp an old status as newly checked.
		checkedAt, err := src.StatusSampledAt(device.ID, device.IPAddress)
		if err != nil {
			// No sample this lifetime -> unknown. Do NOT report (a never-polled
			// device is not "down").
			continue
		}
		statusVal, err := src.DeviceStatus(device.ID, device.IPAddress)
		if err != nil {
			continue
		}

		status := "down"
		if statusVal == 1 {
			status = "up"
		}

		result := thothos.MonitoringResult{
			DeviceName: device.Hostname,
			IPAddress:  device.IPAddress,
			DeviceType: device.DeviceType,
			Status:     status,
			CheckedAt:  checkedAt.UTC().Format(time.RFC3339),
		}
		result.PollIntervalSeconds = int(gaps[device.ID].Seconds())

		// Latency is only meaningful for a reachable device; a down device's
		// last-successful latency would be stale/misleading.
		if status == "up" {
			if latency, err := src.PingLatency(device.ID, device.IPAddress); err == nil {
				value := latency
				result.LatencyMs = &value
			}
		}

		// Packet loss is meaningful for both up (degraded) and down (100%).
		if loss, err := src.PacketLoss(device.ID, device.IPAddress); err == nil {
			value := loss
			result.PacketLossPct = &value
		}

		results = append(results, result)
	}

	if len(results) == 0 {
		return nil
	}
	return results
}

// pollGaps returns, by device ID, how often the collector that decides a device's status
// checks it: the pings where they are on, else SNMP.
func pollGaps() map[string]time.Duration {
	gaps := map[string]time.Duration{}
	if lc := GetCollectors(); lc != nil {
		if lc.SNMP != nil {
			maps.Copy(gaps, lc.SNMP.PollGaps())
		}
		if lc.ICMP != nil {
			maps.Copy(gaps, lc.ICMP.PollGaps())
		}
	}
	return gaps
}

// startResultsReporter launches the results reporter goroutine under the session
// context. Split out so StartThothOSSession reads as a list of the loops the
// session owns.
func startResultsReporter(ctx context.Context, cfg ThothOSSessionConfig) {
	safego.Go("thothos-results-reporter", func() {
		runResultsReporter(ctx, cfg)
	})
}

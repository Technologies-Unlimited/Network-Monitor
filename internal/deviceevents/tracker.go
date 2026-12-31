// Package deviceevents turns ping results into the few messages ThothOS needs to
// alert a business (reportDeviceEvents, ThothOS#4228): one for each change that
// lasted, one when a device starts going up and down, and one when it settles.
//
// The tracker is told every ping result. It keeps what it knows in SQLite, so a
// restart reports nothing twice, and writes each message to the device_events
// table in the same transaction. Sending them is internal/api's part.
package deviceevents

import (
	"encoding/json"
	"net/netip"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Policy is what ThothOS says about one address: its polling template's trigger
// time and its monitoring template's limits. Zero values are not set.
type Policy struct {
	Wait           time.Duration
	LatencyLimitMs *float64
	LossLimitPct   *float64
}

// device is what the tracker remembers of one device.
type device struct {
	Status  gate
	Latency gate
	Loss    gate
	// WithNetwork: it is down with every other device, which was told as one.
	WithNetwork bool `json:",omitempty"`

	lastOrder int64
	readAt    time.Time // the last ping, this run
	latencyMs *float64  // of the ping being taken
}

// Tracker finds the changes. It is safe for the collector's concurrent pings.
type Tracker struct {
	db *gorm.DB
	// company returns the ThothOS company the monitor is connected to, or "" when
	// it is connected to none: then nothing is followed.
	company func() string
	now     func() time.Time
	wake    chan struct{}

	mu       sync.Mutex
	limits   Limits
	fallback time.Duration     // the wait of a device without a policy of its own, 0 = limits.Wait
	policies map[string]Policy // nil until the first config pull of this run
	// following is the company the maps below belong to.
	following string
	devices   map[string]*device
	netOrder  int64 // the last order number of a message about every device
}

// New creates a tracker with the saved settings.
func New(db *gorm.DB, company func() string) *Tracker {
	t := &Tracker{db: db, company: company, now: time.Now, wake: make(chan struct{}, 1), devices: map[string]*device{}}
	t.ApplySettings(models.GetDeviceAlertSettings(db))
	return t
}

// ApplySettings changes when a change counts, from the next ping on.
func (t *Tracker) ApplySettings(s models.DeviceAlertSettings) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.limits = Limits{
		Wait:        time.Duration(s.WaitSeconds) * time.Second,
		FlapChanges: s.FlapChanges,
		FlapWindow:  time.Duration(s.FlapMinutes) * time.Minute,
	}
}

// SetPolicies replaces what ThothOS says about each address. fallbackWait is the
// trigger time for an address without one, 0 to use the monitor's own setting.
func (t *Tracker) SetPolicies(policies map[string]Policy, fallbackWait time.Duration) {
	byAddress := make(map[string]Policy, len(policies))
	for address, policy := range policies {
		byAddress[Canonical(address)] = policy
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.policies, t.fallback = byAddress, fallbackWait
}

// Canonical gives an IP address its one spelling; anything else is left as it is.
func Canonical(address string) string {
	if ip, err := netip.ParseAddr(address); err == nil {
		return ip.String()
	}
	return address
}

// Wake signals that a message waits to be sent.
func (t *Tracker) Wake() <-chan struct{} { return t.wake }

// ObserveLatency takes the latency of a ping that was answered. ObserveStatus for
// the same ping follows it.
func (t *Tracker) ObserveLatency(d *models.Device, latencyMs float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if known := t.follow(d); known != nil {
		known.latencyMs = &latencyMs
	}
}

// ObserveStatus takes the result of one ping: up or down, and the packets lost.
func (t *Tracker) ObserveStatus(d *models.Device, up bool, lossPct float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	known := t.follow(d)
	if known == nil {
		return
	}
	at := t.now()
	known.readAt = at
	latencyMs := known.latencyMs
	known.latencyMs = nil

	policy := t.policies[Canonical(d.IPAddress)]
	limits := t.limits
	if policy.Wait > 0 {
		limits.Wait = policy.Wait
	} else if t.fallback > 0 {
		limits.Wait = t.fallback
	}

	c := &change{company: t.following, touched: map[string]*device{}}
	status := known.Status.read(!up, at, limits)
	switch status {
	case changed:
		if up {
			t.cameUp(c, d, known)
		} else {
			t.wentDown(c, d, known)
		}
	case bouncing:
		began := known.Status.Began
		c.add(d, known, models.DeviceEvent{
			Kind: "flapping", PreviousState: known.Status.told(), HappenedAt: at,
			Drops: known.Status.Drops, Since: &began,
		})
	case settled:
		began := known.Status.Began
		c.add(d, known, models.DeviceEvent{
			Kind: "settled", PreviousState: "flapping", State: word(!up), HappenedAt: at,
			Drops: known.Status.Drops, Since: &began,
		})
		known.Status.tell(!up)
		if up && known.WithNetwork {
			// The network is there again. The devices lost with this one were told down
			// already; from here on each is followed by itself.
			for id, other := range t.devices {
				if other.WithNetwork {
					other.WithNetwork = false
					c.touched[id] = other
				}
			}
		}
		known.WithNetwork = false
	}
	// Until ThothOS has said what the limits are, what is known of them stays as it was:
	// the first pings after a start come before the first config pull.
	if t.policies != nil {
		// A device lost with the whole network lost all its packets too: that is not a
		// second thing to tell, nor is it while wentDown waits to know which it is.
		if waits := status == changed && known.Status.pending(); !known.WithNetwork && !waits {
			c.limit(d, known, &known.Loss, "packetLossPct", &lossPct, policy.LossLimitPct, at, limits)
		}
		c.limit(d, known, &known.Latency, "latencyMs", latencyMs, policy.LatencyLimitMs, at, limits)
	}

	if known.Status.Count == 1 {
		c.touched[d.ID] = known // a new state, or the first ping of this run
	}
	t.save(c, at)
}

// Forget drops what is held in memory of a device that is no longer pinged. Its
// saved state stays: an edited device is removed and added again.
func (t *Tracker) Forget(deviceID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.devices, deviceID)
}

func word(bad bool) string {
	if bad {
		return "down"
	}
	return "up"
}

// told is the state last told, "" for none.
func (g *gate) told() string {
	if g.Told == nil {
		return ""
	}
	return word(*g.Told)
}

// networkDown reports that every device was told down as one, and none is back yet.
func (t *Tracker) networkDown() bool {
	for _, known := range t.devices {
		if known.WithNetwork {
			return true
		}
	}
	return false
}

// wentDown tells that a device went down, or that every device did: then the
// monitor's own network is gone, and one message says so for all of them.
func (t *Tracker) wentDown(c *change, d *models.Device, known *device) {
	if t.networkDown() {
		known.Status.tell(true)
		known.WithNetwork = true
		c.touched[d.ID] = known
		return
	}
	since := known.Status.Since
	var lost []string
	unsure := false
	for id, other := range t.devices {
		switch {
		case other.readAt.IsZero(): // not pinged in this run: says nothing
		case other.Status.pending():
			lost = append(lost, id)
		case !other.Status.Bad && other.readAt.Before(since):
			unsure = true // its last answer is from before this one went down
		case !other.Status.Bad: // it answered since: the network is there
			t.tellDown(c, d, known)
			return
		}
	}
	// Wait one more ping for those that were not asked again yet.
	if unsure && known.Status.Count <= minReadings {
		return
	}
	if len(lost) < 2 {
		t.tellDown(c, d, known)
		return
	}
	for _, id := range lost {
		other := t.devices[id]
		if other.Status.Since.Before(since) {
			since = other.Status.Since
		}
		other.Status.tell(true)
		other.WithNetwork = true
		c.touched[id] = other
	}
	c.events = append(c.events, models.DeviceEvent{
		DeviceID: models.WholeNetworkID, Kind: "down", PreviousState: "up", HappenedAt: since, DeviceCount: len(lost),
	})
}

func (t *Tracker) tellDown(c *change, d *models.Device, known *device) {
	c.add(d, known, models.DeviceEvent{Kind: "down", PreviousState: known.Status.told(), HappenedAt: known.Status.Since})
	known.Status.tell(true)
}

// cameUp tells that a device came back, or that the devices lost together did.
func (t *Tracker) cameUp(c *change, d *models.Device, known *device) {
	if !known.WithNetwork {
		c.add(d, known, models.DeviceEvent{Kind: "up", PreviousState: known.Status.told(), HappenedAt: known.Status.Since})
		known.Status.tell(false)
		return
	}
	back, still := 0, false
	for _, other := range t.devices {
		if other.WithNetwork && !other.Status.Bad {
			back++
		}
		still = still || other.WithNetwork && other.Status.Bad
	}
	// Wait one more ping for those that were not asked again yet.
	if still && known.Status.Count <= minReadings {
		return
	}
	c.events = append(c.events, models.DeviceEvent{
		DeviceID: models.WholeNetworkID, Kind: "up", PreviousState: "down", HappenedAt: known.Status.Since, DeviceCount: back,
	})
	for id, other := range t.devices {
		if !other.WithNetwork {
			continue
		}
		// One that is still down counts as up again too: its next ping then tells
		// that it is down itself.
		other.WithNetwork = false
		if !other.Status.Bouncing {
			other.Status.tell(false)
		}
		c.touched[id] = other
	}
}

// change is what one ping result leads to: messages, and the states to save with
// them.
type change struct {
	company string
	events  []models.DeviceEvent
	touched map[string]*device
}

func (c *change) add(d *models.Device, known *device, e models.DeviceEvent) {
	e.DeviceID, e.DeviceName, e.IPAddress, e.DeviceType = d.ID, d.Hostname, d.IPAddress, d.DeviceType
	c.events = append(c.events, e)
	c.touched[d.ID] = known
}

// limit follows one reading against its limit. A reading that jumps over and back
// is told once when it stays, never as flapping.
func (c *change) limit(d *models.Device, known *device, g *gate, metric string, value, limit *float64, at time.Time, limits Limits) {
	if limit == nil {
		*g = gate{} // no limit set, or no longer: nothing to be over
		return
	}
	if value == nil {
		return
	}
	over := *value > *limit
	v := g.read(over, at, limits)
	if v != changed && v != settled {
		return
	}
	if g.Told == nil || *g.Told != over {
		kind := "limit_cleared"
		if over {
			kind = "limit_crossed"
		}
		c.add(d, known, models.DeviceEvent{Kind: kind, HappenedAt: at, Metric: metric, Value: *value, LimitValue: *limit})
	}
	g.tell(over)
	c.touched[d.ID] = known
}

// follow returns what is known of a device. It returns nil while the monitor is
// connected to no company, or when the database cannot say what was told before.
func (t *Tracker) follow(d *models.Device) *device {
	company := t.company()
	if company == "" {
		return nil
	}
	if company != t.following {
		// What one company was told, another was not.
		if err := t.start(company); err != nil {
			log.Error().Err(err).Msg("Device events: the saved states could not be read")
			return nil
		}
	}
	if known, ok := t.devices[d.ID]; ok {
		return known
	}
	var rows []models.DeviceEventState
	if err := t.db.Where("device_id = ?", d.ID).Find(&rows).Error; err != nil {
		log.Error().Err(err).Str("device", d.Hostname).Msg("Device events: the saved state could not be read")
		return nil
	}
	known := &device{}
	for _, row := range rows {
		known = t.restore(row, company)
	}
	t.devices[d.ID] = known
	return known
}

// start loads what a company was told of every device that is still pinged, and
// drops the states of deleted ones.
func (t *Tracker) start(company string) error {
	live := t.db.Model(&models.Device{}).Select("id")
	if err := t.db.Where("device_id <> ? AND device_id NOT IN (?)", models.WholeNetworkID, live).
		Delete(&models.DeviceEventState{}).Error; err != nil {
		return err
	}
	pinged := t.db.Model(&models.Device{}).Select("id").Where("icmp_enabled = ?", true)
	var rows []models.DeviceEventState
	if err := t.db.Where("device_id = ? OR device_id IN (?)", models.WholeNetworkID, pinged).Find(&rows).Error; err != nil {
		return err
	}
	t.following, t.devices = company, make(map[string]*device, len(rows))
	for _, row := range rows {
		if row.DeviceID == models.WholeNetworkID {
			t.netOrder = row.LastOrder
			continue
		}
		t.devices[row.DeviceID] = t.restore(row, company)
	}
	return nil
}

// restore reads one saved state. Another company's says nothing but the order
// number, which never goes back.
func (t *Tracker) restore(row models.DeviceEventState, company string) *device {
	known := &device{}
	switch {
	case row.CompanyID == "" && (row.State == "up" || row.State == "down"):
		known.Status.Bad = row.State == "down"
		known.Status.tell(known.Status.Bad)
	case row.CompanyID == company:
		if err := json.Unmarshal([]byte(row.State), known); err != nil {
			log.Error().Err(err).Str("device", row.DeviceID).Msg("Device events: a saved state is unreadable; starting over")
			known = &device{}
		}
	}
	known.lastOrder = row.LastOrder
	return known
}

// save writes the messages and the states they follow from in one transaction, so
// a crash keeps both or neither.
func (t *Tracker) save(c *change, at time.Time) {
	if len(c.events) == 0 && len(c.touched) == 0 {
		return
	}
	for i := range c.events {
		e := &c.events[i]
		e.MessageID, e.CompanyID = uuid.NewString(), c.company
		last := &t.netOrder
		if e.DeviceID != models.WholeNetworkID {
			last = &c.touched[e.DeviceID].lastOrder
		}
		// The time, so that a monitor set up again does not start below its old numbers.
		*last = max(*last+1, at.UnixMilli())
		e.OrderNumber = *last
	}
	states := []models.DeviceEventState{{DeviceID: models.WholeNetworkID, CompanyID: c.company, LastOrder: t.netOrder}}
	for id, known := range c.touched {
		encoded, err := json.Marshal(known)
		if err != nil {
			log.Error().Err(err).Str("device", id).Msg("Device events: a state could not be written")
			return
		}
		states = append(states, models.DeviceEventState{DeviceID: id, CompanyID: c.company, LastOrder: known.lastOrder, State: string(encoded)})
	}
	err := t.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).CreateInBatches(&states, 100).Error; err != nil {
			return err
		}
		if len(c.events) == 0 {
			return nil
		}
		return tx.Create(&c.events).Error
	})
	if err != nil {
		// Start over from what was saved, on the next ping: the change is found again.
		log.Error().Err(err).Msg("Device events: a change could not be saved")
		t.following = ""
		return
	}
	if len(c.events) > 0 {
		for _, e := range c.events {
			log.Info().Str("kind", e.Kind).Str("device", e.DeviceName).Int("drops", e.Drops).Msg("Device event for ThothOS")
		}
		select {
		case t.wake <- struct{}{}:
		default: // one is already waiting
		}
	}
}

package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/deviceevents"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/safego"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/server"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// The sender tries again after deviceEventRetryMin, then twice as long each time, up
// to deviceEventRetryMax. deviceEventIdle is how often it looks for a message that no
// wake-up told it of. Package vars only so tests can shrink them.
var (
	deviceEventRetryMin = 5 * time.Second
	deviceEventRetryMax = 5 * time.Minute
	deviceEventIdle     = 30 * time.Second
)

const (
	// deviceEventsPerRequest keeps one request small; ThothOS takes up to 500.
	deviceEventsPerRequest = 100
	// deviceEventBacklog is how old a waiting message may get before its device's
	// messages are told as one: how the device is now, and how often it went down.
	deviceEventBacklog = 24 * time.Hour
	// deviceEventTime is RFC 3339 with the milliseconds ThothOS keeps.
	deviceEventTime = "2006-01-02T15:04:05.000Z07:00"
)

var (
	deviceEventsMu sync.RWMutex
	deviceEvents   *deviceevents.Tracker
)

// SetDeviceEvents wires the tracker that finds the changes, so the ThothOS session
// can send them and config-apply can hand it the limits. Called once from main.go,
// following the same package-hook pattern as SetCollectors.
func SetDeviceEvents(t *deviceevents.Tracker) {
	deviceEventsMu.Lock()
	defer deviceEventsMu.Unlock()
	deviceEvents = t
}

// getDeviceEvents returns the wired tracker, or nil if none is wired (unit tests).
func getDeviceEvents() *deviceevents.Tracker {
	deviceEventsMu.RLock()
	defer deviceEventsMu.RUnlock()
	return deviceEvents
}

// deviceEventsClient is the subset of *thothos.Client the sender calls, stubbable in
// tests like resultsClient.
type deviceEventsClient interface {
	GetCompanyID() string
	ReportDeviceEvents(proxyName string, events []thothos.DeviceEvent) (*thothos.DeviceEventsResult, error)
}

// deviceEventSender sends the waiting messages to ThothOS, oldest first, and forgets
// each one ThothOS says it has.
type deviceEventSender struct {
	client    deviceEventsClient
	db        *gorm.DB
	proxyName string
	now       func() time.Time
}

// startDeviceEventSender runs the sender under the session context, beside the
// results reporter.
func startDeviceEventSender(ctx context.Context, cfg ThothOSSessionConfig) {
	tracker := getDeviceEvents()
	if tracker == nil {
		return
	}
	sender := &deviceEventSender{client: cfg.Client, db: cfg.DB, proxyName: cfg.ProxyName, now: time.Now}
	safego.Go("thothos-device-events", func() { sender.run(ctx, tracker.Wake()) })
}

func (s *deviceEventSender) run(ctx context.Context, wake <-chan struct{}) {
	var delay, retry time.Duration // the first look is at once: messages may wait from before a restart
	for {
		woken := wake
		if retry > 0 {
			woken = nil // a new change does not cut the pause after a failure short
		}
		select {
		case <-ctx.Done():
			return
		case <-woken:
		case <-time.After(delay):
		}
		more, err := s.sendNext()
		switch {
		case err != nil:
			retry = min(max(retry*2, deviceEventRetryMin), deviceEventRetryMax)
			delay = retry
			log.Warn().Err(err).Dur("retryIn", retry).Msg("Device events could not be sent to ThothOS; they are kept")
		case more:
			delay, retry = 0, 0
		default:
			delay, retry = deviceEventIdle, 0
		}
	}
}

// waitingMessage is one message to send and the rows it stands for.
type waitingMessage struct {
	event thothos.DeviceEvent
	rows  []uint
}

// sendNext sends one request. It reports whether more messages wait, and an error
// when ThothOS did not take what was sent.
func (s *deviceEventSender) sendNext() (more bool, err error) {
	var rows []models.DeviceEvent
	// This company's only: another one is never told of these devices.
	if err := s.db.Where("company_id = ?", s.client.GetCompanyID()).Order("seq").Find(&rows).Error; err != nil {
		return false, err
	}
	waiting := messagesToSend(rows, s.now())
	if len(waiting) == 0 {
		return false, nil
	}
	batch := waiting[:min(len(waiting), deviceEventsPerRequest)]
	events := make([]thothos.DeviceEvent, len(batch))
	for i := range batch {
		events[i] = batch[i].event
	}
	result, err := s.client.ReportDeviceEvents(s.proxyName, events)
	if errors.Is(err, thothos.ErrDeviceEventsUnknown) {
		// It finds these changes in the 30 second report, as it always did. Told again
		// after its upgrade, they would be old news.
		log.Info().Int("messages", len(rows)).Msg("This ThothOS is from before device events; it goes by the monitoring results")
		return false, s.db.Where("company_id = ? AND seq <= ?", s.client.GetCompanyID(), rows[len(rows)-1].Seq).
			Delete(&models.DeviceEvent{}).Error
	}
	if err != nil {
		return false, err
	}

	done := make(map[string]bool, len(batch))
	for _, id := range result.Received {
		done[id] = true
	}
	for _, refused := range result.Refused {
		done[refused.ID] = true
		log.Warn().Str("message", refused.ID).Str("reason", refused.Reason).Msg("ThothOS refused a device event")
	}
	var sent []uint
	taken := 0
	for _, message := range batch {
		if done[message.event.ID] {
			sent = append(sent, message.rows...)
			taken++
		}
	}
	if len(sent) > 0 {
		if err := s.db.Transaction(func(tx *gorm.DB) error {
			for some := range slices.Chunk(sent, 500) { // SQLite bounds the values of one statement
				if err := tx.Where("seq IN ?", some).Delete(&models.DeviceEvent{}).Error; err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return false, err // sent again later; ThothOS knows them by their IDs
		}
	}
	if taken == 0 {
		return false, errors.New("ThothOS took none of the device events")
	}
	// Any it left out wait for the next look: it could not save them just now.
	return taken == len(batch) && len(waiting) > len(batch), nil
}

// messagesToSend turns the waiting rows, oldest first, into messages. A device whose
// messages wait for more than a day gets one instead: nobody wants yesterday's
// alerts one by one.
func messagesToSend(rows []models.DeviceEvent, now time.Time) []waitingMessage {
	type subject struct{ device, metric string } // a limit has its own story, apart from up and down
	bySubject := map[subject][]models.DeviceEvent{}
	for i := range rows {
		of := subject{rows[i].DeviceID, rows[i].Metric}
		bySubject[of] = append(bySubject[of], rows[i])
	}
	messages := make([]waitingMessage, 0, len(rows))
	for _, of := range bySubject {
		if now.Sub(of[0].CreatedAt) <= deviceEventBacklog {
			for i := range of {
				messages = append(messages, waitingMessage{event: wireEvent(&of[i]), rows: []uint{of[i].Seq}})
			}
			continue
		}
		told := summarize(of)
		message := waitingMessage{event: wireEvent(&told)}
		for i := range of {
			message.rows = append(message.rows, of[i].Seq)
		}
		messages = append(messages, message)
	}
	slices.SortFunc(messages, func(a, b waitingMessage) int {
		return cmp.Compare(a.rows[len(a.rows)-1], b.rows[len(b.rows)-1])
	})
	return messages
}

// summarize makes one message of all that wait for one subject. It is the newest,
// so it says how the device is now under an ID and order number that stay the same
// when it is sent again, plus how often the device went down since the first.
func summarize(of []models.DeviceEvent) models.DeviceEvent {
	first, told := &of[0], of[len(of)-1]
	if len(of) == 1 || told.Metric != "" {
		return told
	}
	told.PreviousState = first.PreviousState
	told.Since = &first.HappenedAt
	if first.Since != nil {
		told.Since = first.Since
	}
	told.Drops = 0
	for i := range of {
		switch {
		case of[i].Kind == "down":
			told.Drops++
		case of[i].Kind == "flapping" && i+1 < len(of) && of[i+1].Kind == "settled":
			// The settled one counts these drops too.
		default:
			told.Drops += of[i].Drops
		}
	}
	if told.Kind == "settled" {
		told.Kind, told.State = told.State, ""
	}
	return told
}

// wireEvent writes one row the way ThothOS reads it.
func wireEvent(row *models.DeviceEvent) thothos.DeviceEvent {
	event := thothos.DeviceEvent{
		ID:            row.MessageID,
		Order:         row.OrderNumber,
		DeviceCount:   row.DeviceCount,
		Kind:          row.Kind,
		At:            row.HappenedAt.UTC().Format(deviceEventTime),
		PreviousState: row.PreviousState,
		State:         row.State,
		Drops:         row.Drops,
	}
	if row.DeviceID != models.WholeNetworkID {
		event.Device = &thothos.DeviceEventDevice{ID: row.DeviceID, Name: row.DeviceName, IPAddress: row.IPAddress, Type: row.DeviceType}
	}
	if row.Since != nil {
		event.Since = row.Since.UTC().Format(deviceEventTime)
	}
	if row.Metric != "" {
		event.Metric, event.Value, event.Limit = row.Metric, &row.Value, &row.LimitValue
	}
	return event
}

// deviceEventPolicies reads, for each address ThothOS has a ping target for, the
// limits and the trigger time its templates set. Of several targets for one address
// the one that names this monitor and is on counts. Next come its other ones and those
// that name none, and last those of another monitor; among equals one that is on, then
// one linked to a device. Of several templates that list one device, the lowest ID.
// ThothOS chooses the same way. The second result is the trigger time for an address
// without one: the shortest that any polling template sets, as with the interval.
func deviceEventPolicies(proxyID string, monitors []thothos.ICMPMonitor, monitoring []thothos.ICMPMonitoringTemplate, polling []thothos.ICMPPollingTemplate) (policies map[string]deviceevents.Policy, fallbackWait time.Duration) {
	waits := make(map[string]time.Duration, len(polling))
	for i := range polling {
		wait := intervalToDuration(polling[i].DowntimeTrigger)
		if wait <= 0 {
			continue
		}
		waits[polling[i].ID] = wait
		if fallbackWait == 0 || wait < fallbackWait {
			fallbackWait = wait
		}
	}

	templates := map[string]*thothos.ICMPMonitoringTemplate{} // by the inventory device they list
	for i := range monitoring {
		for _, deviceID := range monitoring[i].NetworkInventoryIDs {
			if known, ok := templates[deviceID]; !ok || monitoring[i].ID < known.ID {
				templates[deviceID] = &monitoring[i]
			}
		}
	}

	rank := func(m thothos.ICMPMonitor) (r int) {
		off := m.Enabled != nil && !*m.Enabled
		own := proxyID != "" && m.ProxyID == proxyID
		switch {
		case own && !off:
		case own || m.ProxyID == "":
			r += 4
		default:
			r += 8 // another monitor's
		}
		if off {
			r += 2
		}
		if m.NetworkInventoryID == "" {
			r++
		}
		return r
	}
	inOrder := slices.SortedFunc(slices.Values(monitors), func(a, b thothos.ICMPMonitor) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.ID, b.ID))
	})
	policies = make(map[string]deviceevents.Policy, len(monitors))
	for _, monitor := range inOrder {
		address := deviceevents.Canonical(monitor.TargetIP)
		if _, ok := policies[address]; ok {
			continue
		}
		var policy deviceevents.Policy
		if template := templates[monitor.NetworkInventoryID]; template != nil {
			policy.Wait = waits[template.LinkedPollingTemplateID]
			policy.LatencyLimitMs, policy.LossLimitPct = &template.ICMPLatencyThreshold, &template.ICMPLossThreshold
		}
		policies[address] = policy
	}
	return policies, fallbackWait
}

func getDeviceAlertSettings(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusOK, models.GetDeviceAlertSettings(srv.DB))
	}
}

func setDeviceAlertSettings(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		var settings models.DeviceAlertSettings
		if err := c.ShouldBindJSON(&settings); err != nil || !settings.Valid() {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "Use whole numbers: 1 to 86400 seconds, 2 to 100 changes, 1 to 1440 minutes",
			})
			return
		}
		if err := models.SetDeviceAlertSettings(srv.DB, settings); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save the device alert settings"})
			return
		}
		if tracker := getDeviceEvents(); tracker != nil {
			tracker.ApplySettings(settings)
		}
		c.JSON(http.StatusOK, gin.H{"success": true, "message": "Device alert settings saved"})
	}
}

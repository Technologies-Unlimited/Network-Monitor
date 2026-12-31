package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/deviceevents"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/server"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// stubEventsClient is a ThothOS that takes messages, or does not.
type stubEventsClient struct {
	err    error
	refuse map[string]bool // message IDs it refuses
	leave  map[string]bool // message IDs it does not answer
	sent   [][]thothos.DeviceEvent
}

func (c *stubEventsClient) GetCompanyID() string { return "c1" }

func (c *stubEventsClient) ReportDeviceEvents(_ string, events []thothos.DeviceEvent) (*thothos.DeviceEventsResult, error) {
	c.sent = append(c.sent, events)
	if c.err != nil {
		return nil, c.err
	}
	result := &thothos.DeviceEventsResult{Success: true, Version: 1}
	for _, e := range events {
		switch {
		case c.leave[e.ID]:
		case c.refuse[e.ID]:
			result.Refused = append(result.Refused, struct {
				ID     string `json:"id"`
				Reason string `json:"reason"`
			}{e.ID, "not_monitored"})
		default:
			result.Received = append(result.Received, e.ID)
		}
	}
	return result, nil
}

func newEventsDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := newTestDB(t)
	if err := db.AutoMigrate(&models.DeviceEvent{}, &models.DeviceEventState{}); err != nil {
		t.Fatal(err)
	}
	return db
}

var eventStart = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)

// queue saves messages for company c1, one a minute, with IDs m1, m2 and so on.
func queue(t *testing.T, db *gorm.DB, events ...models.DeviceEvent) {
	t.Helper()
	for i := range events {
		at := eventStart.Add(time.Duration(i) * time.Minute)
		e := &events[i]
		e.MessageID, e.HappenedAt, e.CreatedAt, e.OrderNumber = fmt.Sprintf("m%d", i+1), at, at, int64(i+1)
		if e.CompanyID == "" {
			e.CompanyID = "c1"
		}
		if e.DeviceID != models.WholeNetworkID {
			e.DeviceName, e.IPAddress = "Router "+e.DeviceID, "192.0.2.1"
		}
		if err := db.Create(e).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func waitingIDs(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	ids := []string{}
	if err := db.Model(&models.DeviceEvent{}).Order("seq").Pluck("message_id", &ids).Error; err != nil {
		t.Fatal(err)
	}
	return ids
}

func sentIDs(events []thothos.DeviceEvent) []string {
	ids := make([]string, len(events))
	for i := range events {
		ids[i] = events[i].ID
	}
	return ids
}

func eventSender(db *gorm.DB, client deviceEventsClient, now time.Time) *deviceEventSender {
	return &deviceEventSender{client: client, db: db, proxyName: "Monitor 1", now: func() time.Time { return now }}
}

// TestDeviceEventsWaitForThothOS: an hour without ThothOS loses nothing and changes no
// order, and what ThothOS took is not sent again.
func TestDeviceEventsWaitForThothOS(t *testing.T) {
	db := newEventsDB(t)
	queue(t, db,
		models.DeviceEvent{DeviceID: "a", Kind: "down", PreviousState: "up"},
		models.DeviceEvent{DeviceID: "b", Kind: "down", PreviousState: "up"},
		models.DeviceEvent{DeviceID: "a", Kind: "up", PreviousState: "down"},
	)
	client := &stubEventsClient{err: errors.New("unreachable")}
	sender := eventSender(db, client, eventStart.Add(time.Hour))
	for range 3 {
		if _, err := sender.sendNext(); err == nil {
			t.Fatal("a failed send must say so")
		}
	}
	if got := waitingIDs(t, db); !slices.Equal(got, []string{"m1", "m2", "m3"}) {
		t.Fatalf("waiting after failures = %q", got)
	}

	client.err, client.sent = nil, nil
	for range 2 {
		if more, err := sender.sendNext(); err != nil || more {
			t.Fatalf("sendNext = %v, %v", more, err)
		}
	}
	if len(client.sent) != 1 || !slices.Equal(sentIDs(client.sent[0]), []string{"m1", "m2", "m3"}) {
		t.Fatalf("sent = %+v, want the three messages once, in order", client.sent)
	}
	if got := waitingIDs(t, db); len(got) != 0 {
		t.Fatalf("waiting after ThothOS took them = %q", got)
	}
}

// TestDeviceEventsAnsweredOneByOne: a refused message is done with, and one ThothOS
// did not name is sent again.
func TestDeviceEventsAnsweredOneByOne(t *testing.T) {
	db := newEventsDB(t)
	queue(t, db,
		models.DeviceEvent{DeviceID: "a", Kind: "down"},
		models.DeviceEvent{DeviceID: "b", Kind: "down"},
		models.DeviceEvent{DeviceID: "c", Kind: "down"},
	)
	client := &stubEventsClient{refuse: map[string]bool{"m1": true}, leave: map[string]bool{"m2": true}}
	sender := eventSender(db, client, eventStart)
	if more, err := sender.sendNext(); err != nil || more {
		t.Fatalf("sendNext = %v, %v; what was left out waits for the next look", more, err)
	}
	if got := waitingIDs(t, db); !slices.Equal(got, []string{"m2"}) {
		t.Fatalf("waiting = %q, want m2", got)
	}
	if _, err := sender.sendNext(); err == nil {
		t.Fatal("an answer that takes nothing must slow the sender down")
	}
}

func TestDeviceEventsAreSentInParts(t *testing.T) {
	db := newEventsDB(t)
	events := make([]models.DeviceEvent, deviceEventsPerRequest+5)
	for i := range events {
		events[i] = models.DeviceEvent{DeviceID: fmt.Sprint(i), Kind: "down"}
	}
	queue(t, db, events...)
	client := &stubEventsClient{}
	sender := eventSender(db, client, eventStart)
	if more, err := sender.sendNext(); err != nil || !more {
		t.Fatalf("sendNext = %v, %v, want more", more, err)
	}
	if more, err := sender.sendNext(); err != nil || more {
		t.Fatalf("sendNext = %v, %v, want no more", more, err)
	}
	if len(client.sent[0]) != deviceEventsPerRequest || client.sent[1][0].ID != fmt.Sprintf("m%d", deviceEventsPerRequest+1) {
		t.Fatalf("parts = %d and %d messages", len(client.sent[0]), len(client.sent[1]))
	}
}

// TestAnotherCompanysDeviceEventsStay: a monitor moved to another company does not
// tell it about the first one's devices.
func TestAnotherCompanysDeviceEventsStay(t *testing.T) {
	db := newEventsDB(t)
	queue(t, db, models.DeviceEvent{DeviceID: "a", Kind: "down", CompanyID: "c2"}, models.DeviceEvent{DeviceID: "b", Kind: "down"})
	client := &stubEventsClient{}
	if _, err := eventSender(db, client, eventStart).sendNext(); err != nil {
		t.Fatal(err)
	}
	if len(client.sent) != 1 || !slices.Equal(sentIDs(client.sent[0]), []string{"m2"}) {
		t.Fatalf("sent = %+v, want this company's message only", client.sent)
	}
	if got := waitingIDs(t, db); !slices.Equal(got, []string{"m1"}) {
		t.Fatalf("waiting = %q, want the other company's", got)
	}
}

// TestADaysBacklogIsOneMessageADevice: how the device is now, and how often it went
// down, for each device that waited more than a day.
func TestADaysBacklogIsOneMessageADevice(t *testing.T) {
	db := newEventsDB(t)
	began := eventStart.Add(-10 * time.Minute)
	queue(t, db,
		models.DeviceEvent{DeviceID: "a", Kind: "down", PreviousState: "up"},
		models.DeviceEvent{DeviceID: "a", Kind: "limit_crossed", Metric: "latencyMs", Value: 200, LimitValue: 100},
		models.DeviceEvent{DeviceID: "a", Kind: "up", PreviousState: "down"},
		models.DeviceEvent{DeviceID: "a", Kind: "limit_cleared", Metric: "latencyMs", Value: 20, LimitValue: 100},
		models.DeviceEvent{DeviceID: "b", Kind: "flapping", PreviousState: "up", Drops: 2, Since: &began},
		models.DeviceEvent{DeviceID: "a", Kind: "flapping", PreviousState: "up", Drops: 2, Since: &began},
		models.DeviceEvent{DeviceID: "a", Kind: "settled", PreviousState: "flapping", State: "up", Drops: 6, Since: &began},
		models.DeviceEvent{DeviceID: "a", Kind: "down", PreviousState: "up"},
		models.DeviceEvent{DeviceID: "b", Kind: "settled", PreviousState: "flapping", State: "down", Drops: 9, Since: &began},
	)
	client := &stubEventsClient{}
	sender := eventSender(db, client, eventStart.Add(25*time.Hour))
	if _, err := sender.sendNext(); err != nil {
		t.Fatal(err)
	}
	got := client.sent[0]
	if !slices.Equal(sentIDs(got), []string{"m4", "m8", "m9"}) {
		t.Fatalf("sent = %q, want the newest of each", sentIDs(got))
	}
	if a := got[1]; a.Kind != "down" || a.Drops != 8 || a.PreviousState != "up" || a.Since != "2026-01-02T03:00:00.000Z" {
		t.Errorf("device a = %+v, want down after 1 + 6 + 1 drops", a)
	}
	if b := got[2]; b.Kind != "down" || b.State != "" || b.Drops != 9 || b.PreviousState != "up" || b.Since != "2026-01-02T02:50:00.000Z" {
		t.Errorf("device b = %+v, want down after 9 drops", b)
	}
	if left := waitingIDs(t, db); len(left) != 0 {
		t.Fatalf("waiting = %q, want none: each message stands for all of its device's", left)
	}
}

// TestAnOlderThothOSHearsFromTheReport: it does not know the operation, so nothing is
// kept for it.
func TestAnOlderThothOSHearsFromTheReport(t *testing.T) {
	db := newEventsDB(t)
	queue(t, db, models.DeviceEvent{DeviceID: "a", Kind: "down"})
	client := &stubEventsClient{err: thothos.ErrDeviceEventsUnknown}
	if more, err := eventSender(db, client, eventStart).sendNext(); err != nil || more {
		t.Fatalf("sendNext = %v, %v", more, err)
	}
	if got := waitingIDs(t, db); len(got) != 0 {
		t.Fatalf("waiting = %q, want none", got)
	}
}

// TestDeviceEventSenderKeepsTrying runs the loop: ThothOS is away at first, and the
// message arrives once without a second wake-up.
func TestDeviceEventSenderKeepsTrying(t *testing.T) {
	oldMin := deviceEventRetryMin
	deviceEventRetryMin = 5 * time.Millisecond
	t.Cleanup(func() { deviceEventRetryMin = oldMin })

	db := newEventsDB(t)
	queue(t, db, models.DeviceEvent{DeviceID: "a", Kind: "down"})
	calls := make(chan int, 10)
	n := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/validate") {
			io.WriteString(w, `{"valid":true,"companyId":"c1","apiKeyId":"k1"}`)
			return
		}
		n++
		calls <- n
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, "away")
			return
		}
		io.WriteString(w, `{"data":{"reportDeviceEvents":{"success":true,"version":1,"received":["m1"],"refused":[]}}}`)
	}))
	defer server.Close()
	client := thothos.NewClient(server.URL, "tk_test")
	if _, err := client.ValidateAPIKey(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		eventSender(db, client, eventStart).run(ctx, nil)
	}()
	for want := 1; want <= 3; want++ {
		select {
		case <-calls:
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d never came", want)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(waitingIDs(t, db)) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := waitingIDs(t, db); len(got) != 0 || len(calls) != 0 {
		t.Fatalf("waiting = %q, further requests = %d", got, len(calls))
	}
}

// TestDeviceEventPolicies: the template of the ping target ThothOS itself would pick.
func TestDeviceEventPolicies(t *testing.T) {
	off := false
	policies, fallback := deviceEventPolicies("p1",
		[]thothos.ICMPMonitor{
			{ID: "1", TargetIP: "192.0.2.1", NetworkInventoryID: "inv-other", ProxyID: "p2"},
			{ID: "2", TargetIP: "192.0.2.1", NetworkInventoryID: "inv-1", ProxyID: "p1"},
			{ID: "3", TargetIP: "2001:DB8::1", NetworkInventoryID: "inv-other", Enabled: &off},
			{ID: "4", TargetIP: "2001:db8:0::1", NetworkInventoryID: "inv-1"},
			{ID: "5", TargetIP: "192.0.2.9"},
			// Another monitor's target is not this one's, and its own that is switched off
			// comes after one for any monitor.
			{ID: "6", TargetIP: "192.0.2.6", NetworkInventoryID: "inv-other", ProxyID: "p2"},
			{ID: "7", TargetIP: "192.0.2.6", NetworkInventoryID: "inv-1"},
			{ID: "8", TargetIP: "192.0.2.7", NetworkInventoryID: "inv-other", ProxyID: "p1", Enabled: &off},
			{ID: "9", TargetIP: "192.0.2.7", NetworkInventoryID: "inv-1"},
		},
		[]thothos.ICMPMonitoringTemplate{
			{ID: "t2", NetworkInventoryIDs: []string{"inv-1"}, ICMPLatencyThreshold: 999},
			{ID: "t1", NetworkInventoryIDs: []string{"inv-1"}, ICMPLatencyThreshold: 150, ICMPLossThreshold: 10, LinkedPollingTemplateID: "poll-1"},
		},
		[]thothos.ICMPPollingTemplate{
			{ID: "poll-1", DowntimeTrigger: thothos.TimeInterval{Minutes: 5}},
			{ID: "poll-2", DowntimeTrigger: thothos.TimeInterval{Seconds: 90}},
			{ID: "poll-3"},
		},
	)
	if fallback != 90*time.Second {
		t.Errorf("fallback wait = %v, want the shortest that is set", fallback)
	}
	for _, address := range []string{"192.0.2.1", "2001:db8::1", "192.0.2.6", "192.0.2.7"} {
		p := policies[address]
		if p.Wait != 5*time.Minute || p.LatencyLimitMs == nil || *p.LatencyLimitMs != 150 || *p.LossLimitPct != 10 {
			t.Errorf("%s = %+v, want template t1 with poll-1", address, p)
		}
	}
	if p, ok := policies["192.0.2.9"]; !ok || p != (deviceevents.Policy{}) {
		t.Errorf("a target without a device = %+v, want no limits", p)
	}
}

func TestDeviceAlertSettings(t *testing.T) {
	db := newEventsDB(t)
	r := gin.New()
	RegisterAuthedSettingsRoutes(r.Group("/api/v1"), server.New(db))
	call := func(method, body string) (int, models.DeviceAlertSettings) {
		req := httptest.NewRequest(method, "/api/v1/settings/device-alerts", strings.NewReader(body))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var got models.DeviceAlertSettings
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return w.Code, got
	}
	if code, got := call(http.MethodGet, ""); code != http.StatusOK || got != models.DefaultDeviceAlertSettings {
		t.Fatalf("GET = %d %+v, want the defaults", code, got)
	}
	want := models.DeviceAlertSettings{WaitSeconds: 120, FlapChanges: 6, FlapMinutes: 15}
	if code, _ := call(http.MethodPut, `{"waitSeconds":120,"flapChanges":6,"flapMinutes":15}`); code != http.StatusOK {
		t.Fatalf("PUT = %d", code)
	}
	for _, body := range []string{
		`{"waitSeconds":0,"flapChanges":6,"flapMinutes":15}`,
		`{"waitSeconds":60,"flapChanges":1,"flapMinutes":15}`,
		`{"waitSeconds":60,"flapChanges":4}`,
		`{"waitSeconds":"soon"}`,
	} {
		if code, _ := call(http.MethodPut, body); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", body, code)
		}
	}
	if _, got := call(http.MethodGet, ""); got != want {
		t.Fatalf("GET = %+v, want %+v", got, want)
	}
}

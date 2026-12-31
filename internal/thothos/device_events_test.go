package thothos

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestReportDeviceEvents_WireShape pins the message as ThothOS reads it
// (deviceEventMessage.ts): a field with nothing to say is left out, not sent empty.
func TestReportDeviceEvents_WireShape(t *testing.T) {
	var got captured
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("server could not decode request body: %v", err)
		}
		io.WriteString(w, `{"data":{"reportDeviceEvents":{"success":true,"version":1,"received":["m1"],"refused":[{"id":"m2","reason":"invalid"}]}}}`)
	}))
	defer server.Close()

	value, limit := 0.0, 5.0
	result, err := NewClient(server.URL, "tk_testkey").ReportDeviceEvents("Monitor 1", []DeviceEvent{
		{ID: "m1", Order: 7, Device: &DeviceEventDevice{ID: "d1", Name: "Router 1", IPAddress: "192.0.2.1"}, Kind: "down", At: "2026-01-02T03:00:00.000Z"},
		{ID: "m2", Order: 8, DeviceCount: 4, Kind: "limit_cleared", At: "2026-01-02T03:01:00.000Z", Metric: "latencyMs", Value: &value, Limit: &limit},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Received) != 1 || result.Received[0] != "m1" || len(result.Refused) != 1 || result.Refused[0].ID != "m2" || result.Refused[0].Reason != "invalid" {
		t.Errorf("result = %+v", result)
	}
	if gotPath != "/api/graphql/network-administration/results" {
		t.Errorf("path = %q", gotPath)
	}
	want := `{"events":[` +
		`{"at":"2026-01-02T03:00:00.000Z","device":{"id":"d1","ipAddress":"192.0.2.1","name":"Router 1"},"id":"m1","kind":"down","order":7},` +
		`{"at":"2026-01-02T03:01:00.000Z","deviceCount":4,"id":"m2","kind":"limit_cleared","limit":5,"metric":"latencyMs","order":8,"value":0}` +
		`],"proxyName":"Monitor 1","version":1}`
	if input, _ := json.Marshal(got.Variables["input"]); string(input) != want {
		t.Errorf("input = %s\nwant    %s", input, want)
	}
}

// TestReportDeviceEvents_OlderThothOS uses the answer the ThothOS route gives for an
// operation it does not have.
func TestReportDeviceEvents_OlderThothOS(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"Operation reportDeviceEvents not supported","requestId":"r1"}`)
	}))
	defer server.Close()
	if _, err := NewClient(server.URL, "tk_testkey").ReportDeviceEvents("", nil); !errors.Is(err, ErrDeviceEventsUnknown) {
		t.Fatalf("err = %v, want ErrDeviceEventsUnknown", err)
	}
}

// TestReportMonitoringResults_SaysItsEventsVersion: ThothOS raises nothing from the
// report of a monitor that sends device events.
func TestReportMonitoringResults_SaysItsEventsVersion(t *testing.T) {
	var got captured
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		io.WriteString(w, `{"data":{"reportMonitoringResults":{"success":true,"upserted":0}}}`)
	}))
	defer server.Close()
	if _, err := NewClient(server.URL, "tk_testkey").ReportMonitoringResults("Monitor 1", nil); err != nil {
		t.Fatal(err)
	}
	input, _ := got.Variables["input"].(map[string]interface{})
	if input["eventsVersion"] != float64(DeviceEventsVersion) {
		t.Errorf("eventsVersion = %v, want %d", input["eventsVersion"], DeviceEventsVersion)
	}
}

package thothos

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestLoginsNeverTravelInTheOpen: a monitor that reaches ThothOS over plain HTTP does not
// ask, and one that is sent from HTTPS to plain HTTP does not follow.
func TestLoginsNeverTravelInTheOpen(t *testing.T) {
	for address, may := range map[string]bool{
		"https://thothos.example":       true,
		"http://thothos.example":        false,
		"http://10.0.0.5:3000":          false,
		"http://localhost.example":      false,
		"http://127.0.0.1.example":      false,
		"http://localhost:3000":         true,
		"http://127.0.0.1:3000":         true,
		"http://[::1]:3000":             true,
		"ftp://localhost":               false,
		"http://localhost@evil.example": false,
	} {
		if got := loginsMayTravel(address); got != may {
			t.Errorf("loginsMayTravel(%q) = %v", address, got)
		}
	}

	client := NewClient("http://10.0.0.5:3000", "tk_test")
	client.SetProxyID("p1")
	if _, _, err := client.PullMonitorConfig(""); !errors.Is(err, ErrPlainHTTP) {
		t.Errorf("err = %v", err)
	}

	asked := false
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.RedirectHandler(plain.URL, http.StatusPermanentRedirect))
	defer tls.Close()
	client = NewClient(tls.URL, "tk_test")
	client.httpClient.Transport = tls.Client().Transport
	client.SetProxyID("p1")
	if _, _, err := client.PullMonitorConfig(""); err == nil || !strings.Contains(err.Error(), "plain HTTP") || asked {
		t.Errorf("err = %v, asked over plain HTTP: %v", err, asked)
	}
}

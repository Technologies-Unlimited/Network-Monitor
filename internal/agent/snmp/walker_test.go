package snmp

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/gosnmp/gosnmp"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Each device is polled at its own interval; one without has the collector's default.
func TestSNMPIntervalPerDevice(t *testing.T) {
	c := NewCollector(nil, nil)
	tmpl := &models.SNMPTemplate{Version: "v2c"}
	c.AddDevice(&models.Device{ID: "plain"}, tmpl)
	c.AddDevice(&models.Device{ID: "slow", SNMPInterval: 900}, tmpl)
	got := map[string]time.Duration{}
	for device, interval := range c.intervals() {
		got[device.Device.ID] = interval
	}
	if len(got) != 2 || got["plain"] != defaultInterval || got["slow"] != 15*time.Minute {
		t.Fatalf("intervals = %v", got)
	}
}

func TestSNMPAddRemoveDeviceCount(t *testing.T) {
	c := NewCollector(nil, nil)
	tmpl := &models.SNMPTemplate{ID: "t1", Version: "v2c", Community: "public"}

	c.AddDevice(&models.Device{ID: "d1", Hostname: "h1", IPAddress: "10.0.0.1"}, tmpl)
	c.AddDevice(&models.Device{ID: "d2", Hostname: "h2", IPAddress: "10.0.0.2"}, tmpl)
	if c.GetDeviceCount() != 2 {
		t.Fatalf("after 2 adds count=%d", c.GetDeviceCount())
	}

	c.RemoveDevice("d1")
	if c.GetDeviceCount() != 1 {
		t.Fatalf("after remove count=%d", c.GetDeviceCount())
	}
}

// ThothOS and people spell the protocols in several ways. A password without its
// protocol, or a protocol without its password, is not used.
func TestConfigureV3(t *testing.T) {
	login := models.SNMPLogin{Username: "u", AuthPassword: "auth-pass", PrivPassword: "priv-pass"}
	cases := []struct {
		login      models.SNMPLogin
		auth, priv string
		flags      gosnmp.SnmpV3MsgFlags
		wantAuth   gosnmp.SnmpV3AuthProtocol
		wantPriv   gosnmp.SnmpV3PrivProtocol
	}{
		{login, "SHA-256", "AES-256", gosnmp.AuthPriv, gosnmp.SHA256, gosnmp.AES256},
		{login, "sha512", "AES128", gosnmp.AuthPriv, gosnmp.SHA512, gosnmp.AES},
		{login, "MD5", "des", gosnmp.AuthPriv, gosnmp.MD5, gosnmp.DES},
		{login, "SHA", "none", gosnmp.AuthNoPriv, gosnmp.SHA, gosnmp.NoPriv},
		{login, "", "AES", gosnmp.NoAuthNoPriv, gosnmp.NoAuth, gosnmp.NoPriv},
		{models.SNMPLogin{Username: "u"}, "SHA", "AES", gosnmp.NoAuthNoPriv, gosnmp.NoAuth, gosnmp.NoPriv},
	}
	for _, tc := range cases {
		client := &gosnmp.GoSNMP{}
		ConfigureV3(client, tc.login, tc.auth, tc.priv)
		usm := client.SecurityParameters.(*gosnmp.UsmSecurityParameters)
		if client.MsgFlags != tc.flags || usm.AuthenticationProtocol != tc.wantAuth || usm.PrivacyProtocol != tc.wantPriv || usm.UserName != "u" {
			t.Errorf("%q with %q: flags %v, auth %v, priv %v", tc.auth, tc.priv, client.MsgFlags, usm.AuthenticationProtocol, usm.PrivacyProtocol)
		}
	}
}

// standIn answers SNMP v2c on this machine for whoever says the right community.
func standIn(t *testing.T, community string, values map[string]gosnmp.SnmpPDU) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	was := port
	port = uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	t.Cleanup(func() { conn.Close(); port = was })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			decoder := gosnmp.GoSNMP{Version: gosnmp.Version2c}
			asked, err := decoder.SnmpDecodePacket(buffer[:n])
			if err != nil || asked.Community != community {
				continue // like a device: a wrong login gets no answer
			}
			asked.PDUType = gosnmp.GetResponse
			for i := range asked.Variables {
				name := asked.Variables[i].Name
				asked.Variables[i] = gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
				if value, ok := values[name]; ok {
					value.Name = name
					asked.Variables[i] = value
				}
			}
			if answer, err := asked.MarshalMsg(); err == nil {
				conn.WriteTo(answer, from)
			}
		}
	}()
}

type seen struct {
	mu sync.Mutex
	up []bool
}

func (s *seen) ObserveStatus(_ *models.Device, up bool, _ float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.up = append(s.up, up)
}
func (s *seen) Forget(string) {}

// A device is read with its own login and OIDs, every kind of number included, and one
// that only SNMP watches gets a status that ThothOS hears of.
func TestPollReadsADevice(t *testing.T) {
	standIn(t, "site-string", map[string]gosnmp.SnmpPDU{
		".1.3.6.1.2.1.1.3.0":        {Type: gosnmp.TimeTicks, Value: uint32(4711)},
		".1.3.6.1.2.1.31.1.1.1.6.1": {Type: gosnmp.Counter64, Value: uint64(5_000_000_000)},
		".1.3.6.1.2.1.2.2.1.10.1":   {Type: gosnmp.Counter32, Value: uint32(77)},
		".1.3.6.1.4.1.9999.1.0":     {Type: gosnmp.Integer, Value: -12},
		".1.3.6.1.2.1.1.5.0":        {Type: gosnmp.OctetString, Value: "core"},
	})
	c := NewCollector(snmpLeakReg, nil)
	observer := &seen{}
	c.SetObserver(observer)
	template := &models.SNMPTemplate{Version: "v2c", Community: "site-string", OIDs: []models.OID{
		{Name: "up time", OID: "1.3.6.1.2.1.1.3.0"}, {Name: "octets", OID: "1.3.6.1.2.1.31.1.1.1.6.1"},
		{Name: "in", OID: "1.3.6.1.2.1.2.2.1.10.1"}, {Name: "temperature", OID: "1.3.6.1.4.1.9999.1.0"},
		{Name: "name", OID: "1.3.6.1.2.1.1.5.0"},
	}}
	device := &models.Device{ID: "polled", IPAddress: "127.0.0.1", SNMPTimeout: 1}
	poll := func() {
		c.AddDevice(device, template)
		c.pollDevice(context.Background(), c.devices[device.ID])
	}
	poll()
	t.Cleanup(func() { c.RemoveDevice(device.ID) })
	for name, want := range map[string]float64{"up time": 4711, "octets": 5e9, "in": 77, "temperature": -12} {
		if got := testutil.ToFloat64(snmpLeakReg.SNMPValue.WithLabelValues(device.ID, device.IPAddress, name)); got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if _, seen := snmpLeakReg.StatusSampledAt(device.ID, device.IPAddress); !seen || snmpLeakReg.HasPingSample(device.ID, device.IPAddress) {
		t.Error("an answer over SNMP must give a status and no ping")
	}

	// A template with nothing to read still says whether the device is there.
	template.OIDs = nil
	poll()
	// The login was changed on the device: it does not answer, and one OID says so for all.
	template.OIDs = slices.Repeat([]models.OID{{Name: "in", OID: "1.3.6.1.2.1.2.2.1.10.1"}}, 20)
	template.Community = "old-string"
	began := time.Now()
	poll()
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("a device that is not there was asked for %s", took)
	}
	if !slices.Equal(observer.up, []bool{true, true, false}) {
		t.Errorf("told up = %v, want true, true, false", observer.up)
	}
}

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/database"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/deviceevents"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/middleware"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/server"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// configThothOS stands in for ThothOS as a monitor sees it: it checks the key, answers
// heartbeats with the current version, and hands out its settings page by page. The real
// thothos.Client and the real storing run against it.
type configThothOS struct {
	server *httptest.Server

	mu        sync.Mutex
	config    map[string]any
	keyGone   bool   // the key is refused
	keyEnds   string // when it runs out, "" for never
	down      bool   // nothing answers sensibly
	older     bool   // a ThothOS from before pullMonitorConfig
	pageSize  int
	lostPage  bool   // no page after the first is answered
	midPull   func() // runs before each page after the first
	pulls     []map[string]any
	heartbeat []map[string]any
}

const (
	v2String = "v2-site-string"
	v3User   = "v3-site-user"
	v3Auth   = "v3-auth-password"
	v3Priv   = "v3-priv-password"
)

var allLogins = []string{v2String, v3User, v3Auth, v3Priv}

func newConfigThothOS(t *testing.T) *configThothOS {
	t.Helper()
	f := &configThothOS{pageSize: 1000}
	if err := json.Unmarshal([]byte(`{
		"oids": [{"_id":"oid-1","oidName":"up time","oid":"1.3.6.1.2.1.1.3.0"},{"_id":"oid-2","oidName":"in","oid":"1.3.6.1.2.1.2.2.1.10.1"}],
		"snmpv2Settings": [{"_id":"v2-1","communityName":"Switches","readCommunity":"`+v2String+`"}],
		"snmpv3Settings": [{"_id":"v3-1","communityName":"Routers","userName":"`+v3User+`","authMethod":"SHA-256","authPassword":"`+v3Auth+`","encryptionMethod":"AES-128","encryptionPassword":"`+v3Priv+`"}],
		"snmpv2Templates": [{"_id":"t2","templateName":"Switch","oidIds":["oid-1","oid-2","oid-gone"],"snmpv2SettingId":"v2-1"}],
		"snmpv3Templates": [{"_id":"t3","templateName":"Router","oidIds":["oid-1"],"snmpv3SettingId":"v3-1"}],
		"snmpv2PollingTemplates": [], "snmpv3PollingTemplates": [],
		"icmpTemplates": [{"_id":"i1","templateName":"Ping","icmpLossThreshold":12.5,"icmpLatencyThreshold":80}],
		"icmpPollingTemplates": [{"_id":"p1","name":"Often","frequency":1.5,"downtimeTrigger":{"minutes":1.5}},{"_id":"p2","name":"Rare","downtimeTrigger":{"hours":1}}],
		"supernets": [{"_id":"sn","name":"Site","supernet":{"address":"10.0.0.0","mask":16}}],
		"subnets": [], "pools": [], "vlans": [{"_id":"vl","name":"Voice","vlanNumber":20}],
		"ipAddresses": [{"_id":"a1","address":"10.0.0.1","isUsed":true},{"_id":"a2","address":"10.0.0.2"},{"_id":"a3","address":"10.0.0.3"}],
		"devices": [
			{"id":"d-switch","name":"Switch","address":"10.0.0.1","ping":{"intervalSeconds":30,"timeoutSeconds":1.5,"retries":2},
			 "snmp":{"version":"v2","templateId":"t2","intervalSeconds":120,"timeoutSeconds":4,"retries":3},"limits":{"latencyMs":80,"packetLossPct":12.5,"downAfterSeconds":45}},
			{"id":"d-router","name":"Router","address":"10.0.0.2","ping":null,"snmp":{"version":"v3","templateId":"t3"},"limits":{"latencyMs":null,"packetLossPct":null,"downAfterSeconds":null}}
		],
		"missing": []
	}`), &f.config); err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.server.Close)
	return f
}

func (f *configThothOS) version() string {
	stored, _ := json.Marshal(f.config)
	sum := sha256.Sum256(stored)
	return hex.EncodeToString(sum[:16])
}

func (f *configThothOS) answer(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	say := func(status int, answer any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(answer)
	}
	body, _ := io.ReadAll(r.Body)
	switch {
	case f.down || f.lostPage && strings.Contains(string(body), `"after"`):
		w.WriteHeader(http.StatusTeapot) // not an answer, and not one the client retries
	case strings.HasSuffix(r.URL.Path, "/api/auth/api-key/validate") && f.keyGone:
		say(401, map[string]any{"valid": false, "error": "Invalid or expired API key"})
	case strings.HasSuffix(r.URL.Path, "/api/auth/api-key/validate"):
		say(200, map[string]any{"valid": true, "companyId": "c1", "apiKeyId": "k1", "expiresAt": f.keyEnds})
	case f.keyGone:
		say(401, map[string]any{"errors": []any{map[string]any{"message": "Authentication required", "extensions": map[string]any{"code": "UNAUTHENTICATED"}}}})
	default:
		var asked struct {
			Query     string
			Variables map[string]any
		}
		json.Unmarshal(body, &asked)
		switch {
		case strings.Contains(asked.Query, "registerProxy"):
			say(200, map[string]any{"data": map[string]any{"registerProxy": map[string]any{"_id": "p1", "proxyName": "test"}}})
		case strings.Contains(asked.Query, "proxyHeartbeat"):
			f.heartbeat = append(f.heartbeat, asked.Variables["status"].(map[string]any))
			answer := map[string]any{"_id": "p1"}
			if !f.older {
				answer["currentConfigVersion"] = f.version()
			}
			say(200, map[string]any{"data": map[string]any{"proxyHeartbeat": answer}})
		case strings.Contains(asked.Query, "pullMonitorConfig") && !f.older:
			f.pulls = append(f.pulls, asked.Variables)
			say(200, map[string]any{"data": map[string]any{"pullMonitorConfig": f.page(asked.Variables)}})
		default:
			say(400, map[string]any{"error": "Operation " + strings.Split(strings.Fields(asked.Query)[1], "(")[0] + " not supported"})
		}
	}
}

func (f *configThothOS) page(asked map[string]any) map[string]any {
	after, _ := asked["after"].(string)
	if after != "" && f.midPull != nil {
		f.midPull()
	}
	if after == "" && asked["heldVersion"] == f.version() {
		return map[string]any{"version": f.version(), "changed": false}
	}
	addresses, _ := f.config["ipAddresses"].([]any)
	from := 0
	if after != "" {
		from = 1 + slices.IndexFunc(addresses, func(a any) bool { return a.(map[string]any)["_id"] == after })
	}
	to := min(from+f.pageSize, len(addresses))
	answer := map[string]any{"version": f.version(), "changed": true, "next": nil}
	if to < len(addresses) {
		answer["next"] = addresses[to-1].(map[string]any)["_id"]
	}
	config := map[string]any{}
	if after == "" {
		for part, rows := range f.config {
			config[part] = rows
		}
	}
	config["ipAddresses"] = addresses[from:to]
	answer["config"] = config
	return answer
}

// set changes the settings in ThothOS. The JSON path is made of names and row ids.
func (f *configThothOS) set(value any, path ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var at any = f.config
	for i, name := range path {
		last := i == len(path)-1
		switch within := at.(type) {
		case map[string]any:
			if last {
				within[name] = value
			}
			at = within[name]
		case []any:
			at = within[slices.IndexFunc(within, func(row any) bool {
				r := row.(map[string]any)
				return r["_id"] == name || r["id"] == name
			})]
		}
	}
}

func (f *configThothOS) with(change func(*configThothOS)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

// connected gives a monitor with a database like the real one, that is signed in to f.
func connected(t *testing.T, f *configThothOS) (*gorm.DB, *thothos.Client) {
	t.Helper()
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "monitor.db"))
	db, err := database.Initialize()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return db, signIn(t, f, db)
}

func signIn(t *testing.T, f *configThothOS, db *gorm.DB) *thothos.Client {
	t.Helper()
	client := thothos.NewClient(f.server.URL, "tk_test")
	if _, err := client.ValidateAPIKey(); err != nil {
		t.Fatal(err)
	}
	client.SetProxyID("p1")
	if err := models.SetThothOSConfig(db, &models.ThothOSConfig{URL: f.server.URL, APIKey: "tk_test", ProxyName: "test"}); err != nil {
		t.Fatal(err)
	}
	resetAuthState(t)
	middleware.SetStandaloneMode(false)
	middleware.SetGlobalAuthContext(&middleware.AuthContext{CompanyID: "c1", APIKeyID: "k1", ProxyID: "p1"})
	return client
}

func mustSync(t *testing.T, db *gorm.DB, client *thothos.Client) ApplyResult {
	t.Helper()
	res, err := syncConfig(db, client)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return res
}

// contents is every row that the settings may touch, as stored.
func contents(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var all strings.Builder
	for _, table := range []string{"thothos_copy", "o_ids", "snmp_templates", "snmp_template_oids", "devices"} {
		var rows []map[string]any
		if err := db.Table(table).Order("rowid").Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			delete(row, "confirmed_at")
			fmt.Fprintf(&all, "%s %v\n", table, row)
		}
	}
	return all.String()
}

func deviceAt(t *testing.T, db *gorm.DB, address string) models.Device {
	t.Helper()
	var device models.Device
	if err := db.Preload("SNMPTemplate.OIDs").First(&device, "ip_address = ?", address).Error; err != nil {
		t.Fatalf("device at %s: %v", address, err)
	}
	return device
}

// TestNewMonitorGetsEverything: after one pull a monitor that knew nothing polls each
// device its own way, and a restart without ThothOS goes on with that.
func TestNewMonitorGetsEverything(t *testing.T) {
	icmpC, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)

	res := mustSync(t, db, client)
	if res.Unchanged || res.OIDsCreated != 2 || res.SNMPTemplatesSaved != 2 || res.DevicesAdded != 2 || len(res.Warnings) != 0 {
		t.Fatalf("result = %+v", res)
	}

	sw, router := deviceAt(t, db, "10.0.0.1"), deviceAt(t, db, "10.0.0.2")
	if !sw.ICMPEnabled || sw.ICMPInterval != 30 || sw.PingTimeout != 2 || sw.PingCount != 3 || sw.LossLimit != 12.5 ||
		!sw.SNMPEnabled || sw.SNMPInterval != 120 || sw.SNMPTimeout != 4 || sw.SNMPTries != 4 || sw.CompanyID != "c1" || sw.Hostname != "Switch" {
		t.Errorf("switch = %+v", sw)
	}
	if router.ICMPEnabled || !router.SNMPEnabled || router.SNMPInterval != 0 {
		t.Errorf("router = %+v", router)
	}
	if got := sw.SNMPTemplate; got.Version != "v2c" || got.Community != v2String || len(got.OIDs) != 2 {
		t.Errorf("switch template = %+v", got)
	}
	want := models.SNMPLogin{Username: v3User, AuthPassword: v3Auth, PrivPassword: v3Priv}
	if got := router.SNMPTemplate; got.Version != "v3" || got.Login() != want || got.AuthProtocol != "SHA-256" || got.PrivProtocol != "AES-128" || len(got.OIDs) != 1 {
		t.Errorf("router template = %+v", got)
	}
	if icmpC.GetDeviceCount() != 1 || snmpC.GetDeviceCount() != 2 || snmpC.DeviceTemplate(sw.ID).Community != v2String {
		t.Errorf("live collectors: %d pinged, %d over SNMP", icmpC.GetDeviceCount(), snmpC.GetDeviceCount())
	}
	for _, login := range allLogins {
		if strings.Contains(contents(t, db), login) {
			t.Errorf("a login is stored in plain text: %q", login)
		}
	}

	fake.with(func(f *configThothOS) { f.down = true })
	if _, err := syncConfig(db, client); err == nil {
		t.Fatal("ThothOS is away: the pull must fail")
	}
	icmpC, snmpC = withLiveCollectors(t)
	database.LoadDevicesIntoCollectors(db, icmpC, snmpC)
	if icmpC.GetDeviceCount() < 1 || snmpC.GetDeviceCount() != 2 {
		t.Errorf("after a restart: %d pinged, %d over SNMP", icmpC.GetDeviceCount(), snmpC.GetDeviceCount())
	}
}

// TestUnchangedSettingsWriteNothing also covers the opposite: a new password alone is a
// change, and reaches the live collector.
func TestUnchangedSettingsWriteNothing(t *testing.T) {
	_, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)

	before := contents(t, db)
	if res := mustSync(t, db, client); !res.Unchanged || contents(t, db) != before {
		t.Fatalf("result = %+v; rows changed: %v", res, contents(t, db) != before)
	}
	if held := fake.pulls[1]["heldVersion"]; held != fake.version() {
		t.Errorf("held version sent = %v", held)
	}

	switchID, addedBefore := deviceAt(t, db, "10.0.0.1").ID, snmpC.DeviceTemplate(deviceAt(t, db, "10.0.0.1").ID)
	fake.set("new-v2-string", "snmpv2Settings", "v2-1", "readCommunity")
	res := mustSync(t, db, client)
	if res.SNMPTemplatesSaved != 1 || res.DevicesUpdated != 0 || res.OIDsUpdated != 0 {
		t.Errorf("result = %+v, want one template saved and no more", res)
	}
	if got := snmpC.DeviceTemplate(switchID); got == addedBefore || got.Community != "new-v2-string" {
		t.Error("the live collector still polls with the old login")
	}
}

// TestRowsFollowThothOS: what came from ThothOS changes and goes with it, for good where
// it holds a login. What was made on this monitor stays, one that ThothOS came to watch
// included.
func TestRowsFollowThothOS(t *testing.T) {
	icmpC, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	local := models.SNMPTemplate{CompanyID: "c1", Name: "typed here", Version: "v2c", Community: "local-string"}
	if err := db.Create(&local).Error; err != nil {
		t.Fatal(err)
	}
	mine := []models.Device{
		{Hostname: "Old name", IPAddress: "10.0.0.1", CompanyID: "c1", Location: "Rack 4"},
		{Hostname: "Printer", IPAddress: "10.0.0.77", CompanyID: "c1", SNMPEnabled: true, SNMPTemplateID: &local.ID},
	}
	if err := db.Create(&mine).Error; err != nil {
		t.Fatal(err)
	}

	database.LoadDevicesIntoCollectors(db, icmpC, snmpC)

	res := mustSync(t, db, client)
	sw := deviceAt(t, db, "10.0.0.1")
	if res.DevicesAdded != 1 || res.DevicesUpdated != 1 || sw.ID != mine[0].ID || sw.OwnSettings == "" || sw.Hostname != "Switch" || sw.Location != "Rack 4" {
		t.Fatalf("the device made here must be taken over, not doubled: %+v, %+v", res, sw)
	}

	fake.set([]any{fake.config["oids"].([]any)[0]}, "oids")
	fake.set([]any{}, "snmpv2Templates")
	fake.set([]any{}, "snmpv2Settings")
	fake.set([]any{}, "devices")
	fake.set("Renamed", "oids", "oid-1", "oidName")
	res = mustSync(t, db, client)
	if res.OIDsDeleted != 1 || res.OIDsUpdated != 1 || res.SNMPTemplatesDeleted != 1 || res.DevicesRemoved != 2 {
		t.Errorf("result = %+v", res)
	}
	sw = deviceAt(t, db, "10.0.0.1")
	if sw.OwnSettings != "" || sw.ThothOSID != "" || sw.PingCount != 0 || sw.LossLimit != 0 || sw.SNMPTemplateID != nil ||
		sw.SNMPEnabled || sw.Hostname != "Old name" || sw.ICMPInterval != 60 {
		t.Errorf("the device made here must be let go: %+v", sw)
	}
	if printer := deviceAt(t, db, "10.0.0.77"); printer.SNMPTemplate.Community != "local-string" || printer.Hostname != "Printer" {
		t.Errorf("a device made here changed: %+v", printer)
	}
	var routers, templates int64
	db.Model(&models.Device{}).Where("ip_address = ?", "10.0.0.2").Count(&routers)
	db.Unscoped().Model(&models.SNMPTemplate{}).Where("thoth_os_id = ?", "t2").Count(&templates)
	if routers != 0 || templates != 0 {
		t.Errorf("left behind: %d routers, %d templates with a login", routers, templates)
	}
	if icmpC.GetDeviceCount() != 2 || snmpC.GetDeviceCount() != 1 {
		t.Errorf("live collectors: %d pinged, %d over SNMP", icmpC.GetDeviceCount(), snmpC.GetDeviceCount())
	}
}

// TestTakenOverDeviceKeepsItsOwnSettings: what ThothOS turns off, or never says, is as it
// was set here, and an entry that is made anew there goes on with the same device.
func TestTakenOverDeviceKeepsItsOwnSettings(t *testing.T) {
	icmpC, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mine := models.Device{Hostname: "Mine", IPAddress: "10.0.0.1", CompanyID: "c1", ICMPInterval: 300}
	if err := db.Create(&mine).Error; err != nil {
		t.Fatal(err)
	}
	mustSync(t, db, client)
	if sw := deviceAt(t, db, "10.0.0.1"); !sw.SNMPEnabled || sw.ICMPInterval != 30 {
		t.Fatalf("switch = %+v", sw)
	}
	fake.set(nil, "devices", "d-switch", "snmp")
	fake.set(nil, "devices", "d-switch", "ping")
	mustSync(t, db, client)
	if sw := deviceAt(t, db, "10.0.0.1"); sw.SNMPEnabled || sw.SNMPTemplateID != nil || !sw.ICMPEnabled || sw.ICMPInterval != 300 || sw.Hostname != "Switch" {
		t.Errorf("turned off in ThothOS: %+v", sw)
	}
	if snmpC.GetDeviceCount() != 1 { // the router
		t.Errorf("%d devices over SNMP", snmpC.GetDeviceCount())
	}

	fake.set("d-new", "devices", "d-switch", "id")
	fake.set("d-router-new", "devices", "d-router", "id")
	routerID := deviceAt(t, db, "10.0.0.2").ID
	mustSync(t, db, client)
	var devices []models.Device
	db.Find(&devices)
	if len(devices) != 2 || deviceAt(t, db, "10.0.0.1").ID != mine.ID || deviceAt(t, db, "10.0.0.2").ID != routerID || icmpC.GetDeviceCount() != 1 {
		t.Errorf("%d devices, want the same two", len(devices))
	}
	fake.set([]any{}, "devices")
	mustSync(t, db, client)
	if sw := deviceAt(t, db, "10.0.0.1"); sw.Hostname != "Mine" || sw.ThothOSID != "" || sw.OwnSettings != "" {
		t.Errorf("let go: %+v", sw)
	}
}

// TestOwnSettingsThatNoLongerFit: the template a device made here had, or its address, can
// be gone when ThothOS lets the device go. That must not stop the pull.
func TestOwnSettingsThatNoLongerFit(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	all := fake.config["devices"].([]any)
	fake.set([]any{}, "devices")
	mustSync(t, db, client)
	var pulled models.SNMPTemplate
	db.First(&pulled, "thoth_os_id = ?", "t2")
	mine := models.Device{Hostname: "Mine", IPAddress: "10.0.0.1", CompanyID: "c1", SNMPEnabled: true, SNMPTemplateID: &pulled.ID}
	if err := db.Create(&mine).Error; err != nil {
		t.Fatal(err)
	}
	fake.set(all, "devices")
	mustSync(t, db, client)

	// Its entry moves, another one gets the old address, and the template goes.
	fake.set("10.0.0.9", "devices", "d-switch", "address")
	fake.set("10.0.0.1", "devices", "d-router", "address")
	fake.set(nil, "devices", "d-switch", "snmp")
	fake.set([]any{}, "snmpv2Templates")
	mustSync(t, db, client)
	if sw := deviceAt(t, db, "10.0.0.9"); sw.ID != mine.ID || sw.SNMPEnabled || sw.SNMPTemplateID != nil {
		t.Errorf("moved: %+v", sw)
	}
	fake.set([]any{all[1]}, "devices")
	mustSync(t, db, client)
	if sw := deviceAt(t, db, "10.0.0.9"); sw.ID != mine.ID || sw.Hostname != "Mine" || sw.ThothOSID != "" {
		t.Errorf("let go: %+v", sw)
	}
}

// TestKeyWithoutPingSettingsPingsNothingNew: a device is not pinged because nothing was said.
func TestKeyWithoutPingSettingsPingsNothingNew(t *testing.T) {
	icmpC, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	fake.set(nil, "devices", "d-switch", "ping")
	fake.set([]any{"icmp"}, "missing")
	mustSync(t, db, client)
	if deviceAt(t, db, "10.0.0.1").ICMPEnabled || icmpC.GetDeviceCount() != 0 || snmpC.GetDeviceCount() != 2 {
		t.Errorf("%d devices pinged", icmpC.GetDeviceCount())
	}
}

// TestAnotherCompanysDeviceIsNotContinued: with another company the same private address is
// another device.
func TestAnotherCompanysDeviceIsNotContinued(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	theirs := models.Device{Hostname: "Theirs", IPAddress: "10.0.0.1", CompanyID: "c0", ThothOSID: "d-theirs", Location: "Vault"}
	if err := db.Create(&theirs).Error; err != nil {
		t.Fatal(err)
	}
	mustSync(t, db, client)
	if sw := deviceAt(t, db, "10.0.0.1"); sw.ID == theirs.ID || sw.Location != "" {
		t.Errorf("switch = %+v", sw)
	}
}

// TestOIDChangesReachTheLivePoller, also through a template that was made here.
func TestOIDChangesReachTheLivePoller(t *testing.T) {
	_, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)
	var oid models.OID
	db.First(&oid, "thoth_os_id = ?", "oid-1")
	local := models.SNMPTemplate{CompanyID: "c1", Name: "typed here", Version: "v2c", Community: "local-string", OIDs: []models.OID{oid}}
	if err := db.Create(&local).Error; err != nil {
		t.Fatal(err)
	}
	printer := models.Device{Hostname: "Printer", IPAddress: "10.0.0.77", CompanyID: "c1", SNMPEnabled: true, SNMPTemplateID: &local.ID}
	if err := db.Create(&printer).Error; err != nil {
		t.Fatal(err)
	}
	wireDeviceIntoCollectors(db, &printer)

	asked := func(id string) (all []string) {
		for _, oid := range snmpC.DeviceTemplate(id).OIDs {
			all = append(all, oid.OID)
		}
		slices.Sort(all)
		return all
	}
	sw := deviceAt(t, db, "10.0.0.1")
	fake.set("1.3.6.1.2.1.1.5.0", "oids", "oid-1", "oid")
	mustSync(t, db, client)
	if got := asked(sw.ID); !slices.Contains(got, "1.3.6.1.2.1.1.5.0") || len(got) != 2 {
		t.Errorf("the switch is asked for %v", got)
	}
	if got := asked(printer.ID); !slices.Equal(got, []string{"1.3.6.1.2.1.1.5.0"}) {
		t.Errorf("the printer is asked for %v", got)
	}
	fake.set([]any{fake.config["oids"].([]any)[1]}, "oids")
	mustSync(t, db, client)
	if got := asked(sw.ID); len(got) != 1 || len(asked(printer.ID)) != 0 {
		t.Errorf("a deleted OID is still asked for: %v, %v", got, asked(printer.ID))
	}
}

// TestHalfAPullChangesNothing: a page that never comes, and a row that can't be stored,
// leave the monitor exactly as it was, with the version it had.
func TestHalfAPullChangesNothing(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)
	fake.set("New name", "devices", "d-switch", "name")
	fake.set("rotated", "snmpv2Settings", "v2-1", "readCommunity")
	before := contents(t, db)

	unchanged := func(what string) {
		t.Helper()
		if _, err := syncConfig(db, client); err == nil {
			t.Errorf("%s: the sync must fail", what)
		}
		if contents(t, db) != before {
			t.Errorf("%s: the monitor changed", what)
		}
	}
	fake.with(func(f *configThothOS) { f.pageSize, f.lostPage = 1, true })
	unchanged("a page that never comes")
	fake.with(func(f *configThothOS) {
		f.lostPage = false
		f.midPull = func() {
			f.config["ipAddresses"] = append(f.config["ipAddresses"].([]any), map[string]any{"_id": fmt.Sprint(len(f.pulls))})
		}
	})
	unchanged("settings that change between the pages, every time")
	fake.with(func(f *configThothOS) { f.midPull = nil })

	if err := db.Exec("CREATE TRIGGER refuse BEFORE UPDATE ON devices BEGIN SELECT RAISE(ABORT, 'no room'); END").Error; err != nil {
		t.Fatal(err)
	}
	unchanged("a device that can't be stored")
	if err := db.Exec("DROP TRIGGER refuse").Error; err != nil {
		t.Fatal(err)
	}

	mustSync(t, db, client)
	var config thothos.MonitorConfig
	stored, err := loadThothOSCopy(db)
	if err != nil || json.Unmarshal([]byte(stored.Config), &config) != nil {
		t.Fatal("no copy")
	}
	if len(config.IPAddresses) != len(fake.config["ipAddresses"].([]any)) || deviceAt(t, db, "10.0.0.1").Hostname != "New name" {
		t.Errorf("%d addresses stored of %d", len(config.IPAddresses), len(fake.config["ipAddresses"].([]any)))
	}
}

// TestSettingsReachDeviceEvents: each address waits as long as its own template says and
// has its own limits, right after a pull and after a start without ThothOS.
func TestSettingsReachDeviceEvents(t *testing.T) {
	for _, when := range []string{"pulled", "started again"} {
		t.Run(when, func(t *testing.T) {
			withLiveCollectors(t)
			fake := newConfigThothOS(t)
			fake.set(map[string]any{"latencyMs": 100, "downAfterSeconds": 0.2}, "devices", "d-switch", "limits")
			db, client := connected(t, fake)
			if when == "started again" {
				mustSync(t, db, client)
			}
			tracker := deviceevents.New(db, func() string { return "c1" })
			SetDeviceEvents(tracker)
			t.Cleanup(func() { SetDeviceEvents(nil) })
			if when == "started again" {
				UseStoredConfig(db)
			} else {
				mustSync(t, db, client)
			}
			device := &models.Device{ID: "d1", Hostname: "Switch", IPAddress: "10.0.0.1"}
			for range 3 {
				tracker.ObserveLatency(device, 250)
				tracker.ObserveStatus(device, true, 0)
				time.Sleep(150 * time.Millisecond)
			}
			var events []models.DeviceEvent
			if err := db.Find(&events).Error; err != nil {
				t.Fatal(err)
			}
			if len(events) != 1 || events[0].Kind != "limit_crossed" || events[0].LimitValue != 100 {
				t.Fatalf("events = %+v, want the latency limit crossed", events)
			}
		})
	}
}

// TestKeyWithoutPartsLeavesThemAlone: a monitor connected before logins could be handed
// out keeps the ones typed on it, and a part the key may not have is not "nothing".
func TestKeyWithoutPartsLeavesThemAlone(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)

	fake.set([]any{map[string]any{"_id": "v2-1", "communityName": "Switches"}}, "snmpv2Settings")
	fake.set([]any{"logins"}, "missing")
	if res := mustSync(t, db, client); len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "sign in") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if got := deviceAt(t, db, "10.0.0.1").SNMPTemplate.Community; got != v2String {
		t.Errorf("the login that was here is gone: %q", got)
	}

	fake.set(nil, "devices", "d-switch", "ping")
	fake.set([]any{"icmp", "logins"}, "missing")
	if mustSync(t, db, client); !deviceAt(t, db, "10.0.0.1").ICMPEnabled {
		t.Error("a key that may not read the ping settings turned pings off")
	}

	for _, part := range []string{"oids", "snmpv2Templates", "snmpv3Templates", "devices"} {
		fake.set([]any{}, part)
	}
	fake.set([]any{"snmp", "logins"}, "missing")
	res := mustSync(t, db, client)
	if res.OIDsDeleted+res.SNMPTemplatesDeleted+res.DevicesRemoved != 0 || !deviceAt(t, db, "10.0.0.1").SNMPEnabled {
		t.Errorf("a part the key may not have was taken for empty: %+v", res)
	}
}

// TestAnOlderThothOSLeavesEverything: until ThothOS is updated the monitor works as it was
// set up.
func TestAnOlderThothOSLeavesEverything(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)
	before := contents(t, db)
	fake.with(func(f *configThothOS) { f.older = true })
	if _, err := syncConfig(db, client); err != thothos.ErrConfigUnknown {
		t.Errorf("err = %v", err)
	}
	if sendHeartbeat(ThothOSSessionConfig{Client: client, DB: db}) || contents(t, db) != before {
		t.Error("nothing may change")
	}
}

// TestHeartbeatTellsOfNewSettings runs the real session: one pull at the start, none while
// nothing changes, and one more as soon as something does.
func TestHeartbeatTellsOfNewSettings(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	stopSessionOnCleanup(t)
	if _, err := StartThothOSSession(ThothOSSessionConfig{Client: client, DB: db, ProxyName: "test", HeartbeatInterval: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the first pull", func() bool { return heldConfigVersion(db, "c1") != "" })
	beats := func() (beats, pulls int, version any) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if len(fake.heartbeat) == 0 {
			return 0, len(fake.pulls), nil
		}
		return len(fake.heartbeat), len(fake.pulls), fake.heartbeat[len(fake.heartbeat)-1]["configVersion"]
	}
	more := func(n int) {
		t.Helper()
		from, _, _ := beats()
		eventually(t, "a heartbeat", func() bool { now, _, _ := beats(); return now >= from+n })
	}
	more(3) // one that went out before the first pull was stored may have asked for a second
	_, before, _ := beats()
	more(5)
	if _, pulls, version := beats(); pulls != before || version != heldConfigVersion(db, "c1") {
		t.Errorf("%d more pulls while nothing changed; the heartbeat says version %v", pulls-before, version)
	}
	fake.set("Moved", "devices", "d-switch", "name")
	eventually(t, "the change", func() bool { return deviceAt(t, db, "10.0.0.1").Hostname == "Moved" })
}

func eventually(t *testing.T, what string, happened func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if happened() {
			return
		}
	}
	t.Fatalf("%s never came", what)
}

// TestOneRefusalIsNotTheEnd: a refusal that ThothOS does not repeat leaves the monitor
// connected, as the proxy it is.
func TestOneRefusalIsNotTheEnd(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)
	cfg := ThothOSSessionConfig{Client: client, DB: db}
	checkRefusedKey(cfg)
	sendHeartbeat(cfg)
	if len(fake.heartbeat) != 1 || !deviceAt(t, db, "10.0.0.1").SNMPTemplate.HasLogin() {
		t.Errorf("%d heartbeats after a refusal that passed", len(fake.heartbeat))
	}
}

// TestSwitchedOffKeyTakesTheLoginsAway, and nothing else does: not an outage, and not a
// key that merely ran out (ThothOS#7262).
func TestSwitchedOffKeyTakesTheLoginsAway(t *testing.T) {
	soon := time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	cases := []struct {
		name, keyEnds string
		then          func(*configThothOS)
		taken         bool
	}{
		{"switched off", soon, func(f *configThothOS) { f.keyGone = true }, true},
		{"switched off, one that never runs out", "", func(f *configThothOS) { f.keyGone = true }, true},
		{"ran out", past, func(f *configThothOS) { f.keyGone = true }, false},
		{"an outage", soon, func(f *configThothOS) { f.down = true }, false},
	}
	for _, tc := range cases {
		for _, when := range []string{"running", "starting"} {
			t.Run(tc.name+" "+when, func(t *testing.T) {
				icmpC, snmpC := withLiveCollectors(t)
				fake := newConfigThothOS(t)
				fake.keyEnds = tc.keyEnds
				db, client := connected(t, fake)
				mustSync(t, db, client)
				stopSessionOnCleanup(t)
				cfg := ThothOSSessionConfig{Client: client, DB: db, ProxyName: "test", HeartbeatInterval: 20 * time.Millisecond}
				if when == "running" {
					if _, err := StartThothOSSession(cfg); err != nil {
						t.Fatal(err)
					}
				}
				fake.with(tc.then)
				if when == "starting" {
					middleware.SetGlobalAuthContext(nil)
					err := connectSaved(ThothOSSessionConfig{Client: thothos.NewClient(fake.server.URL, "tk_test"), DB: db, ProxyName: "test"}, func() bool { return true })
					if errors.Is(err, errKeySwitchedOff) != tc.taken || err == nil {
						t.Errorf("err = %v", err)
					}
				}
				if tc.taken {
					eventually(t, "the end of the logins", func() bool { return !deviceAt(t, db, "10.0.0.1").SNMPTemplate.HasLogin() })
					eventually(t, "the end of the session", func() bool { return !ThothOSSessionActive() })
				} else {
					time.Sleep(150 * time.Millisecond)
				}
				router := deviceAt(t, db, "10.0.0.2")
				if router.SNMPTemplate.HasLogin() == tc.taken || (snmpC.GetDeviceCount() == 0) != tc.taken {
					t.Errorf("login still here: %v; %d devices over SNMP", router.SNMPTemplate.HasLogin(), snmpC.GetDeviceCount())
				}
				if icmpC.GetDeviceCount() != 1 {
					t.Errorf("%d devices pinged, want the switch as before", icmpC.GetDeviceCount())
				}
				if held := heldConfigVersion(db, "c1"); (held == "") != tc.taken {
					t.Errorf("held version = %q", held)
				}
				if !tc.taken {
					return
				}

				// Signed in again: everything is back, though nothing changed in ThothOS.
				StopThothOSSession()
				fake.with(func(f *configThothOS) { f.keyGone = false })
				mustSync(t, db, signIn(t, fake, db))
				if got := deviceAt(t, db, "10.0.0.2").SNMPTemplate.Login(); got.AuthPassword != v3Auth || snmpC.GetDeviceCount() != 2 {
					t.Errorf("after signing in again: %d devices over SNMP", snmpC.GetDeviceCount())
				}
			})
		}
	}
}

// TestAnotherCompanysAnswerIsNotStored: the monitor was disconnected, or signed in to
// another company, while the pull was on its way.
func TestAnotherCompanysAnswerIsNotStored(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	for name, auth := range map[string]*middleware.AuthContext{"disconnected": nil, "another company": {CompanyID: "c2"}} {
		middleware.SetGlobalAuthContext(auth)
		if _, err := syncConfig(db, client); err != errNoLongerConnected {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if stored, _ := loadThothOSCopy(db); stored != nil {
		t.Error("the settings were stored")
	}
}

// TestNoRouteShowsALogin asks every route of the monitor that answers a GET, connected and
// not, and every one that answers with a template or device it was sent.
func TestNoRouteShowsALogin(t *testing.T) {
	withLiveCollectors(t)
	gin.SetMode(gin.TestMode)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)
	local := models.SNMPTemplate{CompanyID: "c1", Name: "typed here", Version: "v2c", Community: "typed-here-string"}
	if err := db.Create(&local).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	RegisterRoutes(router, &server.Server{DB: db})
	sw := deviceAt(t, db, "10.0.0.1")

	asked := 0
	for _, route := range router.Routes() {
		if route.Method != http.MethodGet || !strings.HasPrefix(route.Path, "/api/") || strings.Contains(route.Path, "/updates") {
			continue
		}
		for _, id := range []string{sw.ID, *sw.SNMPTemplateID, local.ID} {
			path := strings.ReplaceAll(route.Path, ":id", id)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			for _, login := range append(allLogins, "typed-here-string", "v1:") {
				if strings.Contains(w.Body.String(), login) {
					t.Errorf("GET %s shows %q", path, login)
				}
			}
			asked++
			if !strings.Contains(route.Path, ":id") {
				break
			}
		}
	}
	if asked < 40 {
		t.Errorf("only %d routes asked", asked)
	}

	w, body := doJSON(t, router, "PUT", "/api/v1/snmp/templates/"+local.ID, map[string]any{"Name": "renamed"})
	template, _ := body["template"].(map[string]any)
	if w.Code != 200 || template["Name"] != "renamed" || template["LoginSaved"] != true || strings.Contains(w.Body.String(), "typed-here-string") {
		t.Errorf("edit: %d %s", w.Code, w.Body)
	}
	var stored models.SNMPTemplate
	if db.First(&stored, "id = ?", local.ID); stored.Community != "typed-here-string" {
		t.Errorf("a login left blank must stay, got %q", stored.Community)
	}
	w, body = doJSON(t, router, "GET", "/api/v1/monitor", nil)
	communities, _ := body["data"].(map[string]any)["snmpv2Communities"].([]any)
	if w.Code != 200 || len(communities) != 1 || communities[0].(map[string]any)["saved"] != true {
		t.Errorf("the page must say that the login is saved: %v", communities)
	}
}

// TestDeviceSentBackKeepsItsLogin: a script that reads a device, changes one field and
// sends all of it back must not take the login, blank in every answer, from the poller.
func TestDeviceSentBackKeepsItsLogin(t *testing.T) {
	_, snmpC := withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, _ := connected(t, fake)
	local := models.SNMPTemplate{CompanyID: "c1", Name: "typed here", Version: "v2c", Community: "local-string"}
	if err := db.Create(&local).Error; err != nil {
		t.Fatal(err)
	}
	printer := models.Device{Hostname: "Printer", IPAddress: "10.0.0.77", CompanyID: "c1", SNMPEnabled: true, SNMPTemplateID: &local.ID}
	if err := db.Create(&printer).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	RegisterRoutes(router, &server.Server{DB: db})
	path := "/api/v1/devices/" + printer.ID
	_, body := doJSON(t, router, "GET", path, nil)
	device, _ := body["device"].(map[string]any)
	if device == nil {
		device = body
	}
	device["Location"] = "Hall"
	if w, _ := doJSON(t, router, "PUT", path, device); w.Code != 200 {
		t.Fatalf("PUT = %d %s", w.Code, w.Body)
	}
	if template := snmpC.DeviceTemplate(printer.ID); template == nil || template.Community != "local-string" {
		t.Error("the poller lost the login")
	}
	if got := deviceAt(t, db, "10.0.0.77"); got.Location != "Hall" || got.SNMPTemplate.Community != "local-string" {
		t.Errorf("stored: %+v", got)
	}
}

// TestPagesWorkWithoutThothOS, and say how old what they show is.
func TestPagesWorkWithoutThothOS(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	router := gin.New()
	srv := &server.Server{DB: db}
	RegisterMonitorRoutes(router.Group("/api/v1"), srv)
	RegisterIPAMRoutes(router.Group("/api/v1"), srv)
	if w, body := doJSON(t, router, "GET", "/api/v1/ipam", nil); w.Code != 503 || body["error"] == nil {
		t.Errorf("before the first pull: %d %s", w.Code, w.Body)
	}
	mustSync(t, db, client)
	fake.with(func(f *configThothOS) { f.down = true })
	middleware.SetGlobalAuthContext(nil) // as after a start without internet

	_, body := doJSON(t, router, "GET", "/api/v1/ipam", nil)
	data, _ := body["data"].(map[string]any)
	settings, _ := body["settings"].(map[string]any)
	if len(data["ipAddresses"].([]any)) != 3 || body["isConnected"] != false || settings["confirmedAt"] == nil {
		t.Errorf("ipam = %v", body)
	}
	if _, body = doJSON(t, router, "GET", "/api/v1/monitor/icmp/polling", nil); len(body["templates"].([]any)) != 2 {
		t.Errorf("polling templates = %v", body)
	}
}

// TestSyncNowSaysWhatItDid: the button's answer is what was stored, or why nothing was.
func TestSyncNowSaysWhatItDid(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, _ := connected(t, fake)
	router := gin.New()
	RegisterMonitorRoutes(router.Group("/api/v1"), &server.Server{DB: db})
	_, body := doJSON(t, router, "POST", "/api/v1/monitor/sync", nil)
	if applied, _ := body["applied"].(map[string]any); body["success"] != true || applied["devicesAdded"] != 2.0 {
		t.Errorf("answer = %v", body)
	}
	fake.with(func(f *configThothOS) { f.older = true })
	if w, body := doJSON(t, router, "POST", "/api/v1/monitor/sync", nil); w.Code != 502 || !strings.Contains(fmt.Sprint(body["error"]), "update ThothOS") {
		t.Errorf("answer = %d %v", w.Code, body)
	}
}

// TestThothOSRowsAreChangedInThothOS: an edit here would be lost at the next change there,
// or never be put right.
func TestThothOSRowsAreChangedInThothOS(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mustSync(t, db, client)
	sw := deviceAt(t, db, "10.0.0.1")
	router := gin.New()
	RegisterRoutes(router, &server.Server{DB: db})
	var oid models.OID
	db.First(&oid, "thoth_os_id = ?", "oid-1")

	before := contents(t, db)
	for path, want := range map[string]int{
		"/api/v1/devices/" + sw.ID:                     409,
		"/api/v1/snmp/templates/" + *sw.SNMPTemplateID: 409,
		"/api/v1/snmp/oids/" + oid.ID:                  502, // this ThothOS takes no change either
	} {
		for _, method := range []string{"PUT", "DELETE"} {
			if w, _ := doJSON(t, router, method, path, map[string]any{"Name": "x", "Hostname": "x"}); w.Code != want {
				t.Errorf("%s %s = %d, want %d", method, path, w.Code, want)
			}
		}
	}
	if contents(t, db) != before {
		t.Error("an edit that was refused changed something")
	}

	// Disconnected, nobody else looks after them.
	if err := teardownThothOSSession(db); err != nil {
		t.Fatal(err)
	}
	if deviceAt(t, db, "10.0.0.2").SNMPTemplate.HasLogin() {
		t.Error("a disconnected monitor keeps no login from ThothOS")
	}
	own := models.Device{Hostname: "Mine", IPAddress: "10.0.0.5", CompanyID: "c1", ThothOSID: "d-x", OwnSettings: `{"Hostname":"Before"}`}
	if err := db.Create(&own).Error; err != nil {
		t.Fatal(err)
	}
	if w, _ := doJSON(t, router, "PUT", "/api/v1/devices/"+own.ID, map[string]any{"Hostname": "Edited"}); w.Code != 200 {
		t.Errorf("edit after disconnecting = %d", w.Code)
	}
	if got := deviceAt(t, db, "10.0.0.5"); got.Hostname != "Edited" || got.OwnSettings != "" || got.ThothOSID != "" {
		t.Errorf("edited here: %+v", got)
	}
	if w, _ := doJSON(t, router, "DELETE", "/api/v1/devices/"+sw.ID, nil); w.Code != 200 {
		t.Errorf("delete after disconnecting = %d", w.Code)
	}
}

// TestOIDMadeHereIsAdopted: an OID typed here that ThothOS has too becomes that one
// instead of a second row, and one ThothOS doesn't have stays.
func TestOIDMadeHereIsAdopted(t *testing.T) {
	withLiveCollectors(t)
	fake := newConfigThothOS(t)
	db, client := connected(t, fake)
	mine := []models.OID{
		{CompanyID: "c1", OID: "1.3.6.1.2.1.1.3.0", Name: "typed here"},
		{CompanyID: "c1", OID: "1.3.6.1.4.1.9", Name: "only here"},
	}
	if err := db.Create(&mine).Error; err != nil {
		t.Fatal(err)
	}
	if res := mustSync(t, db, client); res.OIDsAdopted != 1 || res.OIDsCreated != 1 {
		t.Fatalf("result = %+v", res)
	}
	fake.set([]any{}, "oids")
	if res := mustSync(t, db, client); res.OIDsDeleted != 2 {
		t.Fatalf("result = %+v", res)
	}
	var left []models.OID
	db.Find(&left)
	if len(left) != 1 || left[0].Name != "only here" || left[0].ThothOSID != "" {
		t.Errorf("left = %+v", left)
	}
}

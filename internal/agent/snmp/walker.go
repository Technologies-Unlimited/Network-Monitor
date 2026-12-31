package snmp

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/agent/schedule"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/metrics"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/gosnmp/gosnmp"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// Collector handles SNMP polling for devices
type Collector struct {
	metrics *metrics.Registry
	// db persists a reachability-derived Device.Status for SNMP-only devices.
	// Without it, Device.Status was written ONLY by the ICMP poller, so a device
	// monitored purely by SNMP stayed 'unknown' forever even while it was being
	// polled successfully — the dashboard counted it as neither up nor down. May
	// be nil in unit tests that only exercise the lifecycle map.
	db      *gorm.DB
	devices map[string]*SNMPDevice
	mu      sync.RWMutex
	// observer is told how each SNMP-only device answered; nil in tests that need none.
	// Set once, before Start.
	observer Observer
}

// Default poll parameters, for a device that has none of its own.
const (
	defaultInterval = 60 * time.Second
	defaultTimeout  = 5 * time.Second
	defaultRetries  = 1
	// maxConcurrentPolls bounds how many devices are asked at the same time.
	maxConcurrentPolls = 50
)

// port is where a device answers SNMP. A package var only so tests can stand one in.
var port uint16 = 161

// sysUpTime answers on every SNMP device: it says that one with no OIDs to read is there.
var sysUpTime = models.OID{OID: "1.3.6.1.2.1.1.3.0", Name: "sysUpTime"}

// Observer follows whether the devices that only SNMP watches answer, like icmp.Observer
// does for pings.
type Observer interface {
	ObserveStatus(device *models.Device, up bool, lossPct float64)
	Forget(deviceID string)
}

// SetObserver wires the observer. Call it before Start and before devices are added.
func (c *Collector) SetObserver(o Observer) {
	c.observer = o
}

// SNMPDevice represents a device configured for SNMP monitoring
type SNMPDevice struct {
	Device   *models.Device
	Template *models.SNMPTemplate
}

// NewCollector creates a new SNMP collector. db may be nil (unit tests that only
// exercise the device lifecycle map); when non-nil the collector persists a
// reachability-derived Device.Status for the SNMP-only devices it polls.
func NewCollector(registry *metrics.Registry, db *gorm.DB) *Collector {
	return &Collector{
		metrics: registry,
		db:      db,
		devices: make(map[string]*SNMPDevice),
	}
}

// AddDevice adds a device with SNMP template to monitor
func (c *Collector) AddDevice(device *models.Device, template *models.SNMPTemplate) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.devices[device.ID] = &SNMPDevice{
		Device:   device,
		Template: template,
	}

	log.Info().
		Str("device", device.Hostname).
		Str("ip", device.IPAddress).
		Str("version", template.Version).
		Msg("Added device to SNMP monitoring")
}

// RemoveDevice removes a device from monitoring
func (c *Collector) RemoveDevice(deviceID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if device, exists := c.devices[deviceID]; exists {
		log.Info().Str("device", device.Device.Hostname).Msg("Removed device from SNMP monitoring")
		delete(c.devices, deviceID)
		// Drain the device's Prometheus series so /metrics (and RSS) don't retain
		// orphaned SNMP children for a device we no longer poll.
		if c.metrics != nil {
			c.metrics.ForgetDevice(deviceID)
		}
		if c.observer != nil && !device.Device.ICMPEnabled {
			c.observer.Forget(deviceID)
		}
	}
}

// Start polls the devices, each at its own interval, until ctx ends.
func (c *Collector) Start(ctx context.Context) {
	log.Info().Msg("SNMP collector started")
	schedule.Every(ctx, maxConcurrentPolls, c.intervals, c.pollDevice)
	log.Info().Msg("SNMP collector stopped")
}

// intervals is how often each device is polled.
func (c *Collector) intervals() map[*SNMPDevice]time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	intervals := make(map[*SNMPDevice]time.Duration, len(c.devices))
	for _, device := range c.devices {
		intervals[device] = schedule.Interval(device.Device.SNMPInterval, defaultInterval)
	}
	return intervals
}

// PollGaps returns, by device ID, the longest usual time between two polls of a device.
func (c *Collector) PollGaps() map[string]time.Duration {
	intervals := c.intervals()
	slowest := make(map[*SNMPDevice]time.Duration, len(intervals))
	for device := range intervals {
		timeout, retries := pollParams(device.Device)
		slowest[device] = time.Duration(retries+1) * timeout
	}
	gaps := make(map[string]time.Duration, len(intervals))
	for device, gap := range schedule.Gaps(maxConcurrentPolls, intervals, slowest) {
		gaps[device.Device.ID] = gap
	}
	return gaps
}

// pollParams is how long a device has for one answer, and how often it is asked again.
func pollParams(device *models.Device) (timeout time.Duration, retries int) {
	timeout, retries = defaultTimeout, defaultRetries
	if device.SNMPTimeout > 0 {
		timeout = time.Duration(device.SNMPTimeout) * time.Second
	}
	if device.SNMPTries > 0 {
		retries = device.SNMPTries - 1
	}
	return timeout, retries
}

// monitored reports whether device is still the one registered under its ID. One that
// was removed or edited while its poll ran is not, and its result is dropped.
func (c *Collector) monitored(device *SNMPDevice) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.devices[device.Device.ID] == device
}

// pollDevice performs SNMP polling on a device
func (c *Collector) pollDevice(ctx context.Context, snmpDevice *SNMPDevice) {
	device := snmpDevice.Device
	template := snmpDevice.Template

	// Create SNMP connection
	snmpClient := &gosnmp.GoSNMP{
		Target:    device.IPAddress,
		Port:      port,
		Community: template.Community,
		Version:   c.getSNMPVersion(template.Version),
		Context:   ctx,
	}
	snmpClient.Timeout, snmpClient.Retries = pollParams(device)

	// Configure SNMPv3 if needed
	if template.Version == "v3" {
		ConfigureV3(snmpClient, template.Login(), template.AuthProtocol, template.PrivProtocol)
	}

	err := snmpClient.Connect()
	if err != nil {
		log.Error().Err(err).Str("device", device.Hostname).Msg("Failed to connect SNMP")
		c.metrics.RecordSNMPFailure(device.ID, device.IPAddress)
		// Connect failed -> the device did not answer SNMP. For an SNMP-only
		// device this is its reachability signal (down); for an ICMP+SNMP device
		// ICMP owns status, so recordReachability no-ops.
		c.recordReachability(device, false)
		return
	}
	defer snmpClient.Conn.Close()

	// Poll each OID in the template, tracking whether the device answered at all
	// so we can persist an honest reachability status for SNMP-only devices.
	answered := false
	oids := template.OIDs
	if len(oids) == 0 {
		oids = []models.OID{sysUpTime}
	}
	for _, oid := range oids {
		value, err := c.readOID(snmpClient, device, oid)
		if ctx.Err() != nil || !c.monitored(snmpDevice) {
			return // stopping, or the device is gone or edited: this says nothing about it
		}
		if err == nil {
			answered = true
			c.metrics.RecordSNMPValue(device.ID, device.IPAddress, oid.Name, value)
			continue
		}
		log.Error().Err(err).Str("device", device.Hostname).Str("oid", oid.OID).Msg("Failed to get SNMP value")
		c.metrics.RecordSNMPFailure(device.ID, device.IPAddress)
		if !answered && strings.Contains(err.Error(), "timeout") {
			break // nobody there: each further OID would only wait as long again
		}
	}
	c.recordReachability(device, answered)
}

// recordReachability records whether a device answered, but ONLY for devices where
// SNMP is the authoritative status writer — i.e. ICMP is disabled. When ICMP is
// enabled it owns up/down (loss-based), so SNMP must not fight it; keeping a single
// writer per device avoids two collectors racing the same column. This closes the
// "SNMP-only device stuck 'unknown' forever even while actively, successfully polled"
// gap, for ThothOS too: its report and its device messages go by the same reading.
func (c *Collector) recordReachability(device *models.Device, reachable bool) {
	if device.ICMPEnabled {
		return
	}
	if c.metrics != nil {
		var status float64
		if reachable {
			status = 1
		}
		c.metrics.RecordDeviceStatus(device.ID, device.IPAddress, status)
	}
	if c.observer != nil {
		c.observer.ObserveStatus(device, reachable, 0) // no packets are counted here
	}
	if c.db == nil {
		return
	}
	updates := map[string]interface{}{}
	if reachable {
		updates["status"] = "up"
		updates["last_seen"] = time.Now()
	} else {
		updates["status"] = "down"
	}
	// A dropped write here means an SNMP-only device's up/down silently never
	// changes in the UI even though polling detected reachability — log it so the
	// stale status is diagnosable.
	if err := c.db.Model(&models.Device{}).Where("id = ?", device.ID).Updates(updates).Error; err != nil {
		log.Error().Err(err).Str("device", device.Hostname).Bool("reachable", reachable).Msg("Failed to persist SNMP reachability status")
	}
}

// readOID asks for a single OID. An error means that the device did not answer it.
func (c *Collector) readOID(client *gosnmp.GoSNMP, device *models.Device, oid models.OID) (interface{}, error) {
	result, err := client.Get([]string{oid.OID})
	if err != nil {
		return nil, err
	}
	if len(result.Variables) == 0 {
		return nil, errors.New("no SNMP variables returned")
	}
	value := pduValue(result.Variables[0])
	log.Debug().
		Str("device", device.Hostname).
		Str("oid", oid.OID).
		Str("name", oid.Name).
		Interface("value", value).
		Msg("SNMP value retrieved")
	return value, nil
}

// getSNMPVersion converts string version to gosnmp version
func (c *Collector) getSNMPVersion(version string) gosnmp.SnmpVersion {
	switch version {
	case "v1":
		return gosnmp.Version1
	case "v2c":
		return gosnmp.Version2c
	case "v3":
		return gosnmp.Version3
	default:
		return gosnmp.Version2c
	}
}

// ConfigureV3 sets a client up for SNMP v3 with the login and protocols given. A protocol
// counts only with its password, and encryption only with authentication.
func ConfigureV3(client *gosnmp.GoSNMP, login models.SNMPLogin, authProtocol, privProtocol string) {
	usm := &gosnmp.UsmSecurityParameters{
		UserName:               login.Username,
		AuthenticationProtocol: gosnmp.NoAuth,
		PrivacyProtocol:        gosnmp.NoPriv,
	}
	client.SecurityModel = gosnmp.UserSecurityModel
	client.MsgFlags = gosnmp.NoAuthNoPriv
	if auth := AuthProtocol(authProtocol); auth != gosnmp.NoAuth && login.AuthPassword != "" {
		client.MsgFlags = gosnmp.AuthNoPriv
		usm.AuthenticationProtocol, usm.AuthenticationPassphrase = auth, login.AuthPassword
		if priv := PrivProtocol(privProtocol); priv != gosnmp.NoPriv && login.PrivPassword != "" {
			client.MsgFlags = gosnmp.AuthPriv
			usm.PrivacyProtocol, usm.PrivacyPassphrase = priv, login.PrivPassword
		}
	}
	client.SecurityParameters = usm
}

// protocolName spells a protocol one way: ThothOS and people write SHA-256, sha256 and
// SHA256 for the same one.
func protocolName(name string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(name))
}

// AuthProtocol converts a name to gosnmp's auth protocol, NoAuth for none.
func AuthProtocol(name string) gosnmp.SnmpV3AuthProtocol {
	switch protocolName(name) {
	case "MD5":
		return gosnmp.MD5
	case "SHA", "SHA1":
		return gosnmp.SHA
	case "SHA224":
		return gosnmp.SHA224
	case "SHA256":
		return gosnmp.SHA256
	case "SHA384":
		return gosnmp.SHA384
	case "SHA512":
		return gosnmp.SHA512
	default:
		return gosnmp.NoAuth
	}
}

// PrivProtocol converts a name to gosnmp's privacy protocol, NoPriv for none.
func PrivProtocol(name string) gosnmp.SnmpV3PrivProtocol {
	switch protocolName(name) {
	case "DES":
		return gosnmp.DES
	case "AES", "AES128":
		return gosnmp.AES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	case "AES192C":
		return gosnmp.AES192C
	case "AES256C":
		return gosnmp.AES256C
	default:
		return gosnmp.NoPriv
	}
}

// pduValue is what a device answered: a float64 for any kind of number, so that it can be
// recorded, and text for all else.
func pduValue(variable gosnmp.SnmpPDU) interface{} {
	switch variable.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		number, _ := new(big.Float).SetInt(gosnmp.ToBigInt(variable.Value)).Float64()
		return number
	}
	switch value := variable.Value.(type) {
	case nil:
		return ""
	case float32:
		return float64(value)
	case float64:
		return value
	case []byte:
		return string(value)
	default:
		return fmt.Sprintf("%v", value)
	}
}

// GetDeviceCount returns the number of monitored devices
func (c *Collector) GetDeviceCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.devices)
}

// DeviceTemplate returns the SNMP template registered for a device (the exact
// pointer pollDevice iterates OIDs on), or nil if the device isn't monitored.
// Exposed so callers/tests can verify the template handed to the collector is
// fully hydrated — critically, that its many2many OIDs association was preloaded
// by the feeding query; an empty template.OIDs means the poller walks nothing.
func (c *Collector) DeviceTemplate(deviceID string) *models.SNMPTemplate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if sd, ok := c.devices[deviceID]; ok {
		return sd.Template
	}
	return nil
}

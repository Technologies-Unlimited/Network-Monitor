package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/deviceevents"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/middleware"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// minPollSeconds floors any poll interval from ThothOS so a mis-typed (or
// zero-fractional) one can never turn a collector into a busy-loop.
const minPollSeconds = 5

// applyMu serializes everything that writes the settings from ThothOS, or takes the
// logins among them away, together with the live collectors that follow it.
var applyMu sync.Mutex

// ApplyResult is the honest account of one look at ThothOS: what was written into
// SQLite and handed to the live collectors.
type ApplyResult struct {
	Version   string `json:"version"`
	Unchanged bool   `json:"unchanged"` // this monitor had that version already

	OIDsAdopted          int `json:"oidsAdopted"`
	OIDsCreated          int `json:"oidsCreated"`
	OIDsUpdated          int `json:"oidsUpdated"`
	OIDsDeleted          int `json:"oidsDeleted"`
	SNMPTemplatesSaved   int `json:"snmpTemplatesSaved"`
	SNMPTemplatesDeleted int `json:"snmpTemplatesDeleted"`
	DevicesAdded         int `json:"devicesAdded"`
	DevicesUpdated       int `json:"devicesUpdated"`
	DevicesRemoved       int `json:"devicesRemoved"`

	Warnings []string `json:"warnings,omitempty"`
}

// errNoLongerConnected means that the monitor was disconnected, or connected to another
// company, while the answer was on its way.
var errNoLongerConnected = errors.New("no longer connected to this company")

// syncConfig asks ThothOS for the settings it has for this monitor, and stores and uses
// them when they are not the ones it has (ThothOS#8558). Whatever fails, the monitor
// goes on with what it had: the new settings count only once all of them are stored.
func syncConfig(db *gorm.DB, client *thothos.Client) (ApplyResult, error) {
	version, config, err := client.PullMonitorConfig(heldConfigVersion(db, client.GetCompanyID()))
	if err != nil {
		return ApplyResult{}, err
	}

	applyMu.Lock()
	defer applyMu.Unlock()
	if auth := middleware.GetGlobalAuthContext(); auth == nil || auth.CompanyID != client.GetCompanyID() {
		return ApplyResult{}, errNoLongerConnected
	}
	now := time.Now()
	if config == nil {
		return ApplyResult{Version: version, Unchanged: true},
			db.Model(&models.ThothOSCopy{}).Where("version = ?", version).
				Updates(map[string]interface{}{"confirmed_at": now, "key_expires_at": client.KeyExpiresAt()}).Error
	}
	return applyConfig(db, models.ThothOSCopy{
		CompanyID: client.GetCompanyID(), Version: version, TakenAt: now, ConfirmedAt: now, KeyExpiresAt: client.KeyExpiresAt(),
	}, config)
}

// heldConfigVersion is the version of the settings this monitor has of a company, or ""
// when it has none.
func heldConfigVersion(db *gorm.DB, companyID string) string {
	stored, err := loadThothOSCopy(db)
	if err != nil || stored == nil || stored.CompanyID != companyID {
		return ""
	}
	return stored.Version
}

// loadThothOSCopy returns the monitor's copy of its settings, nil when it has none.
func loadThothOSCopy(db *gorm.DB) (*models.ThothOSCopy, error) {
	var stored []models.ThothOSCopy
	if err := db.Limit(1).Find(&stored).Error; err != nil || len(stored) == 0 {
		return nil, err
	}
	return &stored[0], nil
}

// applyConfig makes the monitor's own rows what ThothOS says, in one transaction with
// the version, and then has the live collectors follow.
//
// A row that came from ThothOS (it has a ThothOSID) follows ThothOS, deletes too. A row
// made on this monitor stays the monitor's. A part that the key may not have is left as
// it is: an empty list of it says nothing. The caller holds applyMu.
func applyConfig(db *gorm.DB, stored models.ThothOSCopy, config *thothos.MonitorConfig) (ApplyResult, error) {
	res := ApplyResult{Version: stored.Version}
	plain, err := json.Marshal(config.WithoutLogins())
	if err != nil {
		return res, err
	}
	stored.ID, stored.Config = 1, string(plain)

	var live rewiring
	err = db.Transaction(func(tx *gorm.DB) error {
		// First, because it writes: SQLite then gives this transaction its turn before it
		// reads. One that reads first is refused as soon as a ping result was written since.
		if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&stored).Error; err != nil {
			return fmt.Errorf("the copy itself: %w", err)
		}
		templates := map[string]*models.SNMPTemplate{}
		if !config.Lacks("snmp") {
			oids, err := reconcileOIDs(tx, config.OIDs, stored.CompanyID, &res, &live)
			if err != nil {
				return fmt.Errorf("OIDs: %w", err)
			}
			if templates, err = reconcileSNMPTemplates(tx, config, stored.CompanyID, oids, &res, &live); err != nil {
				return fmt.Errorf("SNMP templates: %w", err)
			}
		}
		if err := reconcileDevices(tx, config, stored.CompanyID, templates, &res, &live); err != nil {
			return fmt.Errorf("devices: %w", err)
		}
		return live.load(tx)
	})
	if err != nil {
		return ApplyResult{}, err
	}
	stampLastConfigSync(db)

	usePolicies(config)
	live.follow(db)
	if config.Lacks("logins") {
		res.Warnings = append(res.Warnings, "This monitor's key may not have the device logins; sign in to ThothOS again on this monitor to get them")
	}
	if missing := slices.DeleteFunc(slices.Clone(config.Missing), func(part string) bool { return part == "logins" }); len(missing) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("This monitor's key may not have these settings: %v", missing))
	}
	return res, nil
}

// reconcileOIDs down-syncs ThothOS OIDs into the local oids table and returns the local
// row of each by its ThothOS id:
//   - upstream matches a local row by ThothOS id -> update changed fields.
//   - upstream matches a local row of this company by oid-string with an empty ThothOSID
//     -> ADOPT it (backfill ThothOSID) instead of creating a duplicate.
//   - upstream present nowhere locally -> create it (down-sync).
//   - a local row that is ThothOS-owned (non-empty ThothOSID) but ABSENT from
//     this pull -> DELETE it, so a ThothOS-side delete no longer leaves a stale ghost OID
//     polling forever.
//
// Locally-created OIDs (empty ThothOSID) that have no upstream match are left untouched.
func reconcileOIDs(tx *gorm.DB, upstream []thothos.OID, companyID string, res *ApplyResult, live *rewiring) (map[string]*models.OID, error) {
	var local []models.OID
	if err := tx.Where("company_id = ? OR thoth_os_id <> ''", companyID).Order("created_at").Find(&local).Error; err != nil {
		return nil, err
	}
	byThothOSID := make(map[string]*models.OID, len(upstream))
	byOIDString := make(map[string]*models.OID) // first empty-ThothOSID row per oid-string
	owned := make(map[string]*models.OID)
	for i := range local {
		row := &local[i]
		if row.ThothOSID != "" {
			owned[row.ThothOSID] = row
		} else if _, seen := byOIDString[row.OID]; !seen {
			byOIDString[row.OID] = row
		}
	}

	for _, up := range upstream {
		row, counted := owned[up.ID], &res.OIDsUpdated
		delete(owned, up.ID)
		if row == nil {
			row, counted = byOIDString[up.OID], &res.OIDsAdopted
			delete(byOIDString, up.OID)
		}
		if row == nil {
			row, counted = &models.OID{}, &res.OIDsCreated
		}
		byThothOSID[up.ID] = row
		if row.ID != "" && row.ThothOSID == up.ID && row.Name == up.OIDName && row.OID == up.OID && row.Description == up.Description {
			continue
		}
		row.CompanyID, row.ThothOSID, row.OID, row.Name, row.Description = companyID, up.ID, up.OID, up.OIDName, up.Description
		if err := tx.Save(row).Error; err != nil {
			return nil, err
		}
		*counted++
		if err := live.pollersOf(tx, row.ID); err != nil {
			return nil, err
		}
	}
	for _, gone := range owned {
		if err := tx.Delete(gone).Error; err != nil {
			return nil, err
		}
		if err := live.pollersOf(tx, gone.ID); err != nil {
			return nil, err
		}
		res.OIDsDeleted++
	}
	return byThothOSID, nil
}

// pulledTemplate is an SNMP template of either version, with the login it uses.
type pulledTemplate struct {
	id, name, description, version string
	login                          models.SNMPLogin
	authProtocol, privProtocol     string
	oidIDs                         []string
}

func pulledTemplates(config *thothos.MonitorConfig) []pulledTemplate {
	var pulled []pulledTemplate
	v2 := map[string]thothos.SNMPv2Community{}
	for _, login := range config.SNMPv2Settings {
		v2[login.ID] = login
	}
	for _, t := range config.SNMPv2Templates {
		pulled = append(pulled, pulledTemplate{
			id: t.ID, name: t.TemplateName, description: t.Description, version: "v2c", oidIDs: t.OIDIDs,
			login: models.SNMPLogin{Community: v2[t.SNMPv2SettingID].ReadCommunity},
		})
	}
	v3 := map[string]thothos.SNMPv3Community{}
	for _, login := range config.SNMPv3Settings {
		v3[login.ID] = login
	}
	for _, t := range config.SNMPv3Templates {
		login := v3[t.SNMPv3SettingID]
		pulled = append(pulled, pulledTemplate{
			id: t.ID, name: t.TemplateName, description: t.Description, version: "v3", oidIDs: t.OIDIDs,
			login:        models.SNMPLogin{Username: login.UserName, AuthPassword: login.AuthPassword, PrivPassword: login.EncryptionPassword},
			authProtocol: login.AuthMethod, privProtocol: login.EncryptionMethod,
		})
	}
	return pulled
}

// reconcileSNMPTemplates makes the templates that came from ThothOS what it says now,
// each with its login and OIDs, and returns them by ThothOS id. Every device that uses
// one that changed is rewired.
func reconcileSNMPTemplates(tx *gorm.DB, config *thothos.MonitorConfig, companyID string, oids map[string]*models.OID, res *ApplyResult, live *rewiring) (map[string]*models.SNMPTemplate, error) {
	var local []models.SNMPTemplate
	if err := tx.Preload("OIDs").Where("thoth_os_id <> ''").Find(&local).Error; err != nil {
		return nil, err
	}
	owned := make(map[string]*models.SNMPTemplate, len(local))
	for i := range local {
		owned[local[i].ThothOSID] = &local[i]
	}

	templates := map[string]*models.SNMPTemplate{}
	for _, up := range pulledTemplates(config) {
		row := owned[up.id]
		delete(owned, up.id)
		if row == nil {
			row = &models.SNMPTemplate{ThothOSID: up.id}
		}
		templates[up.id] = row
		before := *row
		row.CompanyID, row.Name, row.Description, row.Version = companyID, up.name, up.description, up.version
		// A key without the logins says nothing about them: one typed on this monitor stays.
		if !config.Lacks("logins") {
			row.SetLogin(up.login)
			row.AuthProtocol, row.PrivProtocol = up.authProtocol, up.privProtocol
		}
		row.OIDs = nil
		for _, id := range up.oidIDs {
			if oid := oids[id]; oid != nil && !slices.ContainsFunc(row.OIDs, func(o models.OID) bool { return o.ID == oid.ID }) {
				row.OIDs = append(row.OIDs, *oid)
			}
		}
		if sameTemplate(&before, row) {
			continue
		}
		wanted := row.OIDs
		if err := tx.Omit(clause.Associations).Save(row).Error; err != nil {
			return nil, err
		}
		if err := tx.Model(row).Omit("OIDs.*").Association("OIDs").Replace(wanted); err != nil {
			return nil, err
		}
		if err := live.usersOf(tx, row.ID); err != nil {
			return nil, err
		}
		res.SNMPTemplatesSaved++
	}

	for _, gone := range owned {
		if err := live.usersOf(tx, gone.ID); err != nil {
			return nil, err
		}
		// For good, with its login: a row that is only marked deleted would keep that.
		if err := tx.Unscoped().Model(&models.Device{}).Where("snmp_template_id = ?", gone.ID).Update("snmp_template_id", nil).Error; err != nil {
			return nil, err
		}
		if err := tx.Model(gone).Association("OIDs").Clear(); err != nil {
			return nil, err
		}
		if err := tx.Unscoped().Delete(gone).Error; err != nil {
			return nil, err
		}
		res.SNMPTemplatesDeleted++
	}
	return templates, nil
}

func sameTemplate(a, b *models.SNMPTemplate) bool {
	byID := func(x, y models.OID) int { return cmp.Compare(x.ID, y.ID) }
	return a.ID == b.ID && a.ID != "" && a.CompanyID == b.CompanyID && a.Name == b.Name && a.Description == b.Description &&
		a.Version == b.Version && a.Login() == b.Login() && a.AuthProtocol == b.AuthProtocol && a.PrivProtocol == b.PrivProtocol &&
		slices.EqualFunc(slices.SortedFunc(slices.Values(a.OIDs), byID), slices.SortedFunc(slices.Values(b.OIDs), byID),
			func(x, y models.OID) bool { return x.ID == y.ID && x.OID == y.OID && x.Name == y.Name })
}

// followedColumns are the fields of a device that ThothOS decides.
var followedColumns = []string{
	"CompanyID", "Hostname", "IPAddress", "Status", "ICMPEnabled", "ICMPInterval", "PingTimeout", "PingCount", "LossLimit",
	"SNMPEnabled", "SNMPTemplateID", "SNMPInterval", "SNMPTimeout", "SNMPTries", "ThothOSID", "OwnSettings",
}

// reconcileDevices makes the devices that came from ThothOS what it says now. A device
// that was made on this monitor at the same address is adopted rather than polled twice,
// and let go again, not deleted, when ThothOS no longer watches it.
func reconcileDevices(tx *gorm.DB, config *thothos.MonitorConfig, companyID string, templates map[string]*models.SNMPTemplate, res *ApplyResult, live *rewiring) error {
	var local []models.Device
	if err := tx.Order("created_at").Find(&local).Error; err != nil {
		return err
	}
	var known []string // the templates that a device can have
	if err := tx.Model(&models.SNMPTemplate{}).Pluck("id", &known).Error; err != nil {
		return err
	}
	watched := make(map[string]bool, len(config.Devices))
	for _, up := range config.Devices {
		watched[up.ID] = true
	}
	owned := make(map[string]*models.Device)
	// The row that a device new to this monitor continues: the first one at its address that
	// was made here, or whose own entry with this company in ThothOS is gone.
	byAddress := make(map[string]*models.Device)
	for i := range local {
		row, address := &local[i], deviceevents.Canonical(local[i].IPAddress)
		if row.ThothOSID != "" {
			owned[row.ThothOSID] = row
		}
		ours := row.ThothOSID == "" || row.OwnSettings != "" || row.CompanyID == companyID
		if ours && !watched[row.ThothOSID] && byAddress[address] == nil {
			byAddress[address] = row
		}
	}

	for _, up := range config.Devices {
		row := owned[up.ID]
		delete(owned, up.ID)
		if row == nil {
			if row = byAddress[deviceevents.Canonical(up.Address)]; row != nil {
				delete(byAddress, deviceevents.Canonical(up.Address))
				if row.ThothOSID == "" {
					keepOwnSettings(row)
				}
				delete(owned, row.ThothOSID)
			}
		}
		counted := &res.DevicesUpdated
		if row == nil {
			// Created first: the columns' own defaults would turn an "off" into an "on".
			row = &models.Device{CompanyID: companyID, Hostname: up.Name, IPAddress: up.Address, Status: "unknown"}
			if err := tx.Create(row).Error; err != nil {
				return err
			}
			counted = &res.DevicesAdded
		}
		before, created := followedOf(row), counted == &res.DevicesAdded
		if created {
			row.ICMPEnabled = false
		}
		followDevice(row, companyID, up, templates, known, config)
		if !created && followedOf(row) == before {
			continue
		}
		*counted++
		if err := tx.Model(row).Select(followedColumns).Updates(row).Error; err != nil {
			return err
		}
		live.device(row.ID)
	}

	// Gone from ThothOS, unless a part is missing that says which devices there are.
	if config.Lacks("icmp") || config.Lacks("ipam") || config.Lacks("inventory") || config.Lacks("snmp") {
		return nil
	}
	for _, gone := range owned {
		if own := ownSettingsOf(gone, known); own != nil {
			own.ping(gone)
			own.snmp(gone)
			gone.Hostname = own.Hostname
			var taken int64 // by a device that ThothOS has at its old address now
			if err := tx.Model(&models.Device{}).Where("ip_address = ? AND id <> ?", own.IPAddress, gone.ID).Count(&taken).Error; err != nil {
				return err
			}
			if taken == 0 {
				gone.IPAddress = own.IPAddress
			}
			gone.ThothOSID, gone.OwnSettings = "", ""
			normalizeDeviceStatus(gone)
			if err := tx.Model(gone).Select(followedColumns).Updates(gone).Error; err != nil {
				return err
			}
			live.device(gone.ID)
		} else {
			if err := tx.Delete(gone).Error; err != nil {
				return err
			}
			live.removed = append(live.removed, gone.ID)
		}
		res.DevicesRemoved++
	}
	return nil
}

// ownSettings are what was set on this monitor for a device that ThothOS then came to
// watch. They count again for whatever ThothOS does not say about it.
type ownSettings struct {
	Hostname, IPAddress        string
	ICMPEnabled, SNMPEnabled   bool
	ICMPInterval, SNMPInterval int
	PingTimeout, PingCount     int
	SNMPTimeout, SNMPTries   int
	LossLimit                  float64
	SNMPTemplateID             *string
}

func keepOwnSettings(d *models.Device) {
	kept, err := json.Marshal(ownSettings{
		Hostname: d.Hostname, IPAddress: d.IPAddress, ICMPEnabled: d.ICMPEnabled, SNMPEnabled: d.SNMPEnabled,
		ICMPInterval: d.ICMPInterval, SNMPInterval: d.SNMPInterval, PingTimeout: d.PingTimeout, PingCount: d.PingCount,
		SNMPTimeout: d.SNMPTimeout, SNMPTries: d.SNMPTries, LossLimit: d.LossLimit, SNMPTemplateID: d.SNMPTemplateID,
	})
	if err == nil {
		d.OwnSettings = string(kept)
	}
}

// ownSettingsOf returns nil for a device that came from ThothOS. A template that is no
// longer among the known ones, because ThothOS deleted it, is left out.
func ownSettingsOf(d *models.Device, known []string) *ownSettings {
	if d.OwnSettings == "" {
		return nil
	}
	own := &ownSettings{Hostname: d.Hostname, IPAddress: d.IPAddress}
	if err := json.Unmarshal([]byte(d.OwnSettings), own); err != nil {
		log.Error().Err(err).Str("device", d.Hostname).Msg("What was set here for a device can't be read")
	}
	if own.SNMPTemplateID != nil && !slices.Contains(known, *own.SNMPTemplateID) {
		own.SNMPEnabled, own.SNMPTemplateID = false, nil
	}
	return own
}

func (o *ownSettings) ping(d *models.Device) {
	d.ICMPEnabled, d.ICMPInterval, d.PingTimeout, d.PingCount, d.LossLimit = o.ICMPEnabled, o.ICMPInterval, o.PingTimeout, o.PingCount, o.LossLimit
}

func (o *ownSettings) snmp(d *models.Device) {
	d.SNMPEnabled, d.SNMPTemplateID, d.SNMPInterval, d.SNMPTimeout, d.SNMPTries = o.SNMPEnabled, o.SNMPTemplateID, o.SNMPInterval, o.SNMPTimeout, o.SNMPTries
}

// followed is what ThothOS decides about a device, to tell whether anything changed.
type followed struct {
	companyID, hostname, address, status, thothosID, template string
	icmp, snmp                                                bool
	icmpInterval, pingTimeout, pingCount                      int
	snmpInterval, snmpTimeout, snmpTries                    int
	lossLimit                                                 float64
}

func followedOf(d *models.Device) followed {
	f := followed{
		companyID: d.CompanyID, hostname: d.Hostname, address: d.IPAddress, status: d.Status, thothosID: d.ThothOSID,
		icmp: d.ICMPEnabled, snmp: d.SNMPEnabled,
		icmpInterval: d.ICMPInterval, pingTimeout: d.PingTimeout, pingCount: d.PingCount, lossLimit: d.LossLimit,
		snmpInterval: d.SNMPInterval, snmpTimeout: d.SNMPTimeout, snmpTries: d.SNMPTries,
	}
	if d.SNMPTemplateID != nil {
		f.template = *d.SNMPTemplateID
	}
	return f
}

// followDevice sets what ThothOS says about a device. What it leaves out is off, or as it
// was set on this monitor for a device that was made here.
func followDevice(row *models.Device, companyID string, up thothos.ConfigDevice, templates map[string]*models.SNMPTemplate, known []string, config *thothos.MonitorConfig) {
	row.CompanyID, row.ThothOSID, row.Hostname, row.IPAddress = companyID, up.ID, up.Name, up.Address
	own := ownSettingsOf(row, known)
	switch {
	case config.Lacks("icmp"):
	case up.Ping != nil:
		row.ICMPEnabled = true
		row.ICMPInterval = max(seconds(up.Ping.IntervalSeconds), minPollSeconds)
		if up.Ping.IntervalSeconds == nil {
			row.ICMPInterval = 60
		}
		row.PingTimeout = seconds(up.Ping.TimeoutSeconds)
		row.PingCount = tries(up.Ping.Retries)
		row.LossLimit = 0
		if up.Limits.PacketLossPct != nil {
			row.LossLimit = *up.Limits.PacketLossPct
		}
	case own != nil:
		own.ping(row)
	default:
		row.ICMPEnabled = false
	}
	switch {
	case config.Lacks("snmp"):
	case up.SNMP != nil && templates[up.SNMP.TemplateID] != nil:
		row.SNMPEnabled = true
		row.SNMPTemplateID = &templates[up.SNMP.TemplateID].ID
		row.SNMPInterval = 0
		if up.SNMP.IntervalSeconds != nil {
			row.SNMPInterval = max(seconds(up.SNMP.IntervalSeconds), minPollSeconds)
		}
		row.SNMPTimeout, row.SNMPTries = seconds(up.SNMP.TimeoutSeconds), tries(up.SNMP.Retries)
	case own != nil:
		own.snmp(row)
	default:
		row.SNMPEnabled, row.SNMPTemplateID = false, nil
	}
	normalizeDeviceStatus(row)
}

// seconds rounds up: a part of a second is never none at all.
func seconds(value *float64) int {
	if value == nil || !(*value > 0) {
		return 0
	}
	return int(math.Ceil(min(*value, math.MaxInt32)))
}

// tries is the first one and each retry, 0 when nothing is said about them.
func tries(retries *float64) int {
	if retries == nil {
		return 0
	}
	return 1 + seconds(retries)
}

// usePolicies hands the device messages what ThothOS says about each address: how long it
// must be down and its limits. An address without a time of its own gets the shortest
// that any polling template sets.
func usePolicies(config *thothos.MonitorConfig) {
	tracker := getDeviceEvents()
	if tracker == nil || config.Lacks("icmp") {
		return
	}
	var fallbackWait time.Duration
	for _, polling := range config.ICMPPollingTemplates {
		if wait := polling.DowntimeTrigger.Duration(); wait > 0 && (fallbackWait == 0 || wait < fallbackWait) {
			fallbackWait = wait
		}
	}
	policies := make(map[string]deviceevents.Policy, len(config.Devices))
	for _, device := range config.Devices {
		policy := deviceevents.Policy{LatencyLimitMs: device.Limits.LatencyMs, LossLimitPct: device.Limits.PacketLossPct}
		if after := device.Limits.DownAfterSeconds; after != nil {
			policy.Wait = time.Duration(*after * float64(time.Second))
		}
		policies[device.Address] = policy
	}
	tracker.SetPolicies(policies, fallbackWait)
}

// UseStoredConfig puts the monitor's copy of the settings back to work after a start.
// The devices, logins and OIDs are read from their own rows with every other device.
func UseStoredConfig(db *gorm.DB) {
	stored, err := loadThothOSCopy(db)
	if err != nil || stored == nil {
		return
	}
	var config thothos.MonitorConfig
	if err := json.Unmarshal([]byte(stored.Config), &config); err != nil {
		log.Error().Err(err).Msg("The stored settings from ThothOS can't be read; they are pulled again")
		return
	}
	usePolicies(&config)
	log.Info().Str("version", stored.Version).Time("takenAt", stored.TakenAt).Time("confirmedAt", stored.ConfirmedAt).
		Msg("Using the stored settings from ThothOS")
}

// forgetLogins deletes every login that came from ThothOS and asks for the settings anew
// at the next connection. The rest of the copy stays, and so does every ping.
func forgetLogins(db *gorm.DB) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	var live rewiring
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.ThothOSCopy{}).Where("id = 1").
			Updates(map[string]interface{}{"version": "", "logins_deleted_at": time.Now()}).Error; err != nil {
			return err
		}
		var templates []models.SNMPTemplate
		if err := tx.Unscoped().Where("thoth_os_id <> ''").Find(&templates).Error; err != nil {
			return err
		}
		for i := range templates {
			templates[i].SetLogin(models.SNMPLogin{})
			if err := tx.Unscoped().Omit(clause.Associations).Save(&templates[i]).Error; err != nil {
				return err
			}
			if err := live.usersOf(tx, templates[i].ID); err != nil {
				return err
			}
		}
		return live.load(tx)
	})
	if err != nil {
		return fmt.Errorf("deleting the device logins: %w", err)
	}
	live.follow(db)
	return nil
}

// rewiring is what the live collectors have to follow once the rows are written.
type rewiring struct {
	changed map[string]bool
	devices []models.Device
	removed []string
}

func (r *rewiring) device(id string) {
	if r.changed == nil {
		r.changed = map[string]bool{}
	}
	r.changed[id] = true
}

// usersOf adds the devices that a template polls.
func (r *rewiring) usersOf(tx *gorm.DB, templateID string) error {
	var ids []string
	if err := tx.Model(&models.Device{}).Where("snmp_template_id = ?", templateID).Pluck("id", &ids).Error; err != nil {
		return err
	}
	for _, id := range ids {
		r.device(id)
	}
	return nil
}

// pollersOf adds the devices with a template, one made here included, that asks for an OID.
func (r *rewiring) pollersOf(tx *gorm.DB, oidID string) error {
	var templates []models.SNMPTemplate
	if err := tx.Model(&models.OID{ID: oidID}).Association("Templates").Find(&templates); err != nil {
		return err
	}
	for _, template := range templates {
		if err := r.usersOf(tx, template.ID); err != nil {
			return err
		}
	}
	return nil
}

// load reads the changed devices as they are now, so that following can't fail halfway.
func (r *rewiring) load(tx *gorm.DB) error {
	ids := make([]string, 0, len(r.changed))
	for id := range r.changed {
		ids = append(ids, id)
	}
	for some := range slices.Chunk(ids, 500) { // SQLite bounds the values of one statement
		var devices []models.Device
		if err := tx.Preload("SNMPTemplate.OIDs").Where("id IN ?", some).Find(&devices).Error; err != nil {
			return err
		}
		r.devices = append(r.devices, devices...)
	}
	return nil
}

func (r *rewiring) follow(db *gorm.DB) {
	for _, id := range r.removed {
		unwireDeviceFromCollectors(id)
	}
	for i := range r.devices {
		device := &r.devices[i]
		unwireDeviceFromCollectors(device.ID)
		wireDeviceIntoCollectors(db, device)
		// Watched only with a login that is gone: how it was says nothing about now.
		if !device.ICMPEnabled && !device.SNMPTemplate.HasLogin() && device.Status != "unknown" {
			if err := db.Model(device).Update("status", "unknown").Error; err != nil {
				log.Error().Err(err).Str("device", device.Hostname).Msg("Failed to set a device that is no longer polled to unknown")
			}
		}
	}
}

// stampLastConfigSync best-effort records the last successful config apply on
// the persisted ProxyConfig row (MFA-login installs). No-op when no row exists.
func stampLastConfigSync(db *gorm.DB) {
	if db == nil {
		return
	}
	var config models.ProxyConfig
	if err := db.First(&config).Error; err != nil {
		return
	}
	if err := db.Model(&config).Update("last_config_sync", time.Now()).Error; err != nil {
		log.Debug().Err(err).Msg("Failed to stamp last config sync on ProxyConfig")
	}
}

// logApplyResult emits a single structured line summarising an apply run.
func logApplyResult(res ApplyResult) {
	if res.Unchanged {
		log.Info().Str("version", res.Version).Msg("The settings from ThothOS have not changed")
		return
	}
	log.Info().
		Str("version", res.Version).
		Int("oidsAdopted", res.OIDsAdopted).
		Int("oidsCreated", res.OIDsCreated).
		Int("oidsUpdated", res.OIDsUpdated).
		Int("oidsDeleted", res.OIDsDeleted).
		Int("snmpTemplatesSaved", res.SNMPTemplatesSaved).
		Int("snmpTemplatesDeleted", res.SNMPTemplatesDeleted).
		Int("devicesAdded", res.DevicesAdded).
		Int("devicesUpdated", res.DevicesUpdated).
		Int("devicesRemoved", res.DevicesRemoved).
		Strs("warnings", res.Warnings).
		Msg("Took over the settings from ThothOS")
}

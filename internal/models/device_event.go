package models

import (
	"strconv"
	"time"

	"gorm.io/gorm"
)

// WholeNetworkID is the DeviceID of a message about every device at once: the
// monitor's own network is gone. No device has an empty ID.
const WholeNetworkID = ""

// DeviceEvent is one message to ThothOS about a change, kept until ThothOS says
// it has it (reportDeviceEvents, ThothOS#4228). The columns are the message's own
// fields; thothos.DeviceEvent describes them.
type DeviceEvent struct {
	Seq       uint   `gorm:"primaryKey"` // the order they were made in, and are sent in
	MessageID string `gorm:"not null;uniqueIndex"`
	// CompanyID is the ThothOS company the monitor was connected to. Messages are
	// sent to that company only, also after the monitor is connected to another.
	CompanyID     string `gorm:"not null;index"`
	DeviceID      string `gorm:"index"`
	DeviceName    string
	IPAddress     string
	DeviceType    string
	Kind          string `gorm:"not null"`
	PreviousState string
	State         string
	HappenedAt    time.Time
	OrderNumber   int64
	Drops         int
	Since         *time.Time
	DeviceCount   int
	Metric        string
	Value         float64
	LimitValue    float64
	CreatedAt     time.Time `gorm:"autoCreateTime"`
}

// DeviceEventState is what the monitor remembers of one device between two pings
// to tell a change from a blink. It outlives a restart, so starting the monitor
// does not report every device as new.
type DeviceEventState struct {
	DeviceID string `gorm:"primaryKey"` // WholeNetworkID for the messages about every device
	// CompanyID is the ThothOS company that was told; "" for the company the
	// monitor reported to before it had messages (see State).
	CompanyID string `gorm:"not null;index"`
	LastOrder int64
	// State is JSON that only internal/deviceevents writes and reads. The migration
	// that first makes this table writes a bare "up" or "down" instead: what the 30
	// second report had already told ThothOS.
	State     string
	UpdatedAt time.Time `gorm:"autoUpdateTime"`
}

// Settings for when a change counts. A trigger time set on the ThothOS polling
// template wins over the wait.
const (
	SettingDeviceAlertWaitSeconds = "device_alert_wait_seconds"
	SettingDeviceFlapChanges      = "device_flap_changes"
	SettingDeviceFlapMinutes      = "device_flap_minutes"
)

// DeviceAlertSettings decide when a device that goes down or up is reported.
type DeviceAlertSettings struct {
	// WaitSeconds is how long a device must stay down (or up) before it counts.
	WaitSeconds int `json:"waitSeconds"`
	// FlapChanges is how many changes within FlapMinutes make a device flapping.
	FlapChanges int `json:"flapChanges"`
	// FlapMinutes is that window, and how long the device must then keep one state
	// to have settled.
	FlapMinutes int `json:"flapMinutes"`
}

// DefaultDeviceAlertSettings: one minute, and four changes in ten minutes.
var DefaultDeviceAlertSettings = DeviceAlertSettings{WaitSeconds: 60, FlapChanges: 4, FlapMinutes: 10}

// Valid reports whether every number is one the monitor can work with.
func (s DeviceAlertSettings) Valid() bool {
	return s.WaitSeconds >= 1 && s.WaitSeconds <= 86400 &&
		s.FlapChanges >= 2 && s.FlapChanges <= 100 &&
		s.FlapMinutes >= 1 && s.FlapMinutes <= 1440
}

// GetDeviceAlertSettings reads the settings. A number that was never set, or that
// cannot be used, is the default.
func GetDeviceAlertSettings(db *gorm.DB) DeviceAlertSettings {
	settings := DefaultDeviceAlertSettings
	for key, field := range map[string]func(*DeviceAlertSettings) *int{
		SettingDeviceAlertWaitSeconds: func(s *DeviceAlertSettings) *int { return &s.WaitSeconds },
		SettingDeviceFlapChanges:      func(s *DeviceAlertSettings) *int { return &s.FlapChanges },
		SettingDeviceFlapMinutes:      func(s *DeviceAlertSettings) *int { return &s.FlapMinutes },
	} {
		value, err := GetSetting(db, key)
		if err != nil {
			continue
		}
		number, err := strconv.Atoi(value)
		if err != nil {
			continue
		}
		tried := settings
		*field(&tried) = number
		if tried.Valid() {
			settings = tried
		}
	}
	return settings
}

// SetDeviceAlertSettings saves all three together.
func SetDeviceAlertSettings(db *gorm.DB, settings DeviceAlertSettings) error {
	return db.Transaction(func(tx *gorm.DB) error {
		for key, number := range map[string]int{
			SettingDeviceAlertWaitSeconds: settings.WaitSeconds,
			SettingDeviceFlapChanges:      settings.FlapChanges,
			SettingDeviceFlapMinutes:      settings.FlapMinutes,
		} {
			if err := SetSetting(tx, key, strconv.Itoa(number)); err != nil {
				return err
			}
		}
		return nil
	})
}

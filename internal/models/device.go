package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Device represents a monitored network device
type Device struct {
	ID          string `gorm:"primaryKey"`
	CompanyID   string `gorm:"not null;index"` // ThothOS company ID for multi-tenancy
	Hostname    string `gorm:"not null;index"`
	IPAddress   string `gorm:"not null;index"` // Changed from uniqueIndex to allow same IP across companies
	MACAddress  string
	Vendor      string
	DeviceType  string // router, switch, server, etc.
	Location    string
	Description string
	// Status is read every dashboard refresh ("devices up" / "devices down"
	// counters), so it gets its own index.
	Status string `gorm:"default:'unknown';index"`
	// PacketLoss is the packet-loss percentage (0-100) from the most recent
	// ICMP poll. A status of "up" with a non-zero PacketLoss is a degraded
	// link — previously loss was discarded and any received packet read as a
	// clean "up".
	PacketLoss  float64 `gorm:"default:0"`
	LastSeen    *time.Time `gorm:"index"`
	// NodeID is the node that watches the device, nil for the server itself. The
	// column references nodes, so an empty string there was refused with every insert.
	NodeID      *string        `gorm:"index"`
	CreatedAt   time.Time      `gorm:"autoCreateTime"`
	UpdatedAt   time.Time      `gorm:"autoUpdateTime"`
	DeletedAt   gorm.DeletedAt `gorm:"index"`

	// Monitoring settings
	ICMPEnabled    bool `gorm:"default:true"`
	ICMPInterval   int  `gorm:"default:60"` // seconds
	SNMPEnabled    bool `gorm:"default:false"`
	SNMPTemplateID *string
	SNMPTemplate   *SNMPTemplate `gorm:"foreignKey:SNMPTemplateID"`

	// What ThothOS says about this device (ThothOS#8558). ThothOSID is empty for a device
	// made on this monitor. OwnSettings are kept for one of those that ThothOS came to watch
	// at the same address: what was set here, as JSON, for when ThothOS lets it go.
	ThothOSID   string `gorm:"index"`
	OwnSettings string `json:"-"`
	// Its own times and limit, 0 for the monitor's.
	PingTimeout  int     `gorm:"default:0"` // seconds to wait for one answer
	PingCount    int     `gorm:"default:0"` // packets of one ping
	LossLimit    float64 `gorm:"default:0"` // percent lost from which it is down
	SNMPInterval int     `gorm:"default:0"` // seconds
	SNMPTimeout  int     `gorm:"default:0"` // seconds to wait for one answer
	SNMPTries    int     `gorm:"default:0"`

	// Relationships
	Alerts []Alert `gorm:"foreignKey:DeviceID"`
}

// BeforeCreate generates UUID for new devices
func (d *Device) BeforeCreate(tx *gorm.DB) error {
	if d.ID == "" {
		d.ID = uuid.New().String()
	}
	return nil
}


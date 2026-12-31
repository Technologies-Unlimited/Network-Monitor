package models

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// SNMPTemplate defines SNMP polling configuration
type SNMPTemplate struct {
	ID          string         `gorm:"primaryKey"`
	CompanyID   string         `gorm:"not null;index"` // ThothOS company ID for multi-tenancy
	ThothOSID   string         `gorm:"index"`          // ID from ThothOS for syncing
	Name        string         `gorm:"not null;index"` // Changed from uniqueIndex to allow same name across companies
	Description string
	Version     string         `gorm:"not null"` // v1, v2c, v3
	Community   string         // For v1/v2c
	Username    string         // For v3
	AuthProtocol string        // For v3: MD5, SHA, SHA224, SHA256, SHA384, SHA512
	AuthPassword string        // For v3
	PrivProtocol string        // For v3: DES, AES, AES192, AES256
	PrivPassword string        // For v3
	CreatedAt   time.Time      `gorm:"autoCreateTime"`
	UpdatedAt   time.Time      `gorm:"autoUpdateTime"`
	DeletedAt   gorm.DeletedAt `gorm:"index"`

	// Relationships
	OIDs    []OID    `gorm:"many2many:snmp_template_oids;"`
	Devices []Device `gorm:"foreignKey:SNMPTemplateID"`
}

// BeforeCreate generates UUID for new SNMP templates.
func (s *SNMPTemplate) BeforeCreate(tx *gorm.DB) error {
	if s.ID == "" {
		s.ID = uuid.New().String()
	}
	return nil
}

// SNMPLogin is what opens a device over SNMP: a community string, or a user name
// with its passwords.
type SNMPLogin struct {
	Community, Username, AuthPassword, PrivPassword string
}

// Login returns the template's login.
func (s *SNMPTemplate) Login() SNMPLogin {
	return SNMPLogin{s.Community, s.Username, s.AuthPassword, s.PrivPassword}
}

// SetLogin replaces the template's login.
func (s *SNMPTemplate) SetLogin(l SNMPLogin) {
	s.Community, s.Username, s.AuthPassword, s.PrivPassword = l.Community, l.Username, l.AuthPassword, l.PrivPassword
}

// HasLogin reports whether there is a login to poll with. Without one a device would
// not answer, and look down.
func (s *SNMPTemplate) HasLogin() bool {
	return s != nil && s.Login() != SNMPLogin{}
}

// MarshalJSON leaves the login out of every answer and export, and says instead that
// one is saved. A form that sends the template back without one keeps it.
func (s SNMPTemplate) MarshalJSON() ([]byte, error) {
	type plain SNMPTemplate
	saved := s.HasLogin()
	s.SetLogin(SNMPLogin{})
	return json.Marshal(struct {
		plain
		LoginSaved bool
	}{plain(s), saved})
}

// secrets lists the columns that are sealed at rest.
func (s *SNMPTemplate) secrets() []*string {
	return []*string{&s.Community, &s.Username, &s.AuthPassword, &s.PrivPassword}
}

// BeforeSave encrypts the SNMP credentials at rest. Community strings, SNMPv3 user
// names and passwords are sensitive; storing plaintext lets anyone with read on
// network-monitor.db pivot to the monitored devices.
func (s *SNMPTemplate) BeforeSave(tx *gorm.DB) error {
	for _, ptr := range s.secrets() {
		enc, err := EncryptField(*ptr)
		if err != nil {
			return err
		}
		*ptr = enc
	}
	return nil
}

// AfterFind decrypts the SNMP credentials after loading.
func (s *SNMPTemplate) AfterFind(tx *gorm.DB) error {
	for _, ptr := range s.secrets() {
		plain, err := DecryptField(*ptr)
		if err != nil {
			return err
		}
		*ptr = plain
	}
	return nil
}

// AfterSave restores plaintext to the in-memory struct after persisting.
func (s *SNMPTemplate) AfterSave(tx *gorm.DB) error {
	return s.AfterFind(tx)
}

// OID represents an SNMP Object Identifier to poll
type OID struct {
	ID          string         `gorm:"primaryKey"`
	CompanyID   string         `gorm:"not null;index"` // ThothOS company ID for multi-tenancy
	ThothOSID   string         `gorm:"index"`          // ID from ThothOS for syncing
	OID         string         `gorm:"not null;index"` // Changed from uniqueIndex to allow same OID across companies
	Name        string         `gorm:"not null"`
	Description string
	Unit        string         // Mbps, %, C, etc.
	DataType    string         // integer, string, counter, gauge
	CreatedAt   time.Time      `gorm:"autoCreateTime"`
	UpdatedAt   time.Time      `gorm:"autoUpdateTime"`
	DeletedAt   gorm.DeletedAt `gorm:"index"`

	// Relationships
	Templates []SNMPTemplate `gorm:"many2many:snmp_template_oids;"`
}

// BeforeCreate generates UUID for new OIDs
func (o *OID) BeforeCreate(tx *gorm.DB) error {
	if o.ID == "" {
		o.ID = uuid.New().String()
	}
	return nil
}

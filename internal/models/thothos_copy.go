package models

import "time"

// ThothOSCopy is the monitor's copy of what ThothOS has set up for it (ThothOS#8558),
// one row. It is written in one transaction with the OIDs, SNMP templates and devices
// made from it, so its version always says what those are.
type ThothOSCopy struct {
	ID        uint   `gorm:"primaryKey"` // always 1
	CompanyID string `gorm:"not null"`
	// Version is what the next heartbeat compares. Empty asks for everything again.
	Version string
	// Config is the answer as JSON, without the logins: those are sealed in the SNMP
	// templates that use them.
	Config string
	// TakenAt is when this version was pulled, ConfirmedAt when ThothOS last said that
	// it is still the current one.
	TakenAt     time.Time
	ConfirmedAt time.Time
	// The key it was pulled with and when that runs out, nil for never. A key refused
	// before then was switched off.
	APIKeyID     string
	KeyExpiresAt *time.Time
	// LoginsDeletedAt is set when the key was switched off or the monitor disconnected.
	LoginsDeletedAt *time.Time
}

// TableName specifies the table name for ThothOSCopy.
func (ThothOSCopy) TableName() string { return "thothos_copy" }

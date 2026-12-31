package models

import (
	"fmt"
	"time"

	"gorm.io/gorm"
)

// Settings represents application settings stored in the database
type Settings struct {
	ID        uint           `gorm:"primaryKey"`
	Key       string         `gorm:"uniqueIndex;not null"`
	Value     string         `gorm:"not null"`
	CreatedAt time.Time      `gorm:"autoCreateTime"`
	UpdatedAt time.Time      `gorm:"autoUpdateTime"`
	DeletedAt gorm.DeletedAt `gorm:"index"`
}

// ThemeType represents available themes
type ThemeType string

const (
	ThemeDark   ThemeType = "dark"
	ThemeLight  ThemeType = "light"
	ThemeSacred ThemeType = "sacred"
)

// GetSetting retrieves a setting value by key. Secret-keyed settings (see
// secretSettingKeys) are transparently decrypted.
func GetSetting(db *gorm.DB, key string) (string, error) {
	var setting Settings
	result := db.Where("key = ?", key).First(&setting)
	if result.Error != nil {
		return "", result.Error
	}
	if secretSettingKeys[key] {
		return DecryptField(setting.Value)
	}
	return setting.Value, nil
}

// SetSetting creates or updates a setting. Secret-keyed settings are
// transparently encrypted before persisting.
func SetSetting(db *gorm.DB, key, value string) error {
	storeValue := value
	if secretSettingKeys[key] {
		enc, err := EncryptField(value)
		if err != nil {
			return err
		}
		storeValue = enc
	}

	var setting Settings
	result := db.Where("key = ?", key).First(&setting)

	if result.Error == gorm.ErrRecordNotFound {
		setting = Settings{Key: key, Value: storeValue}
		return db.Create(&setting).Error
	}
	if result.Error != nil {
		return result.Error
	}
	setting.Value = storeValue
	return db.Save(&setting).Error
}

// GetTheme retrieves the current theme setting
func GetTheme(db *gorm.DB) ThemeType {
	theme, err := GetSetting(db, "theme")
	if err != nil {
		return ThemeDark // Default to dark
	}

	switch ThemeType(theme) {
	case ThemeDark, ThemeLight, ThemeSacred:
		return ThemeType(theme)
	default:
		return ThemeDark
	}
}

// SetTheme sets the theme setting
func SetTheme(db *gorm.DB, theme ThemeType) error {
	return SetSetting(db, "theme", string(theme))
}

// ThothOS Configuration Settings Keys
const (
	SettingThothOSURL    = "thothos_url"
	SettingThothOSAPIKey = "thothos_api_key"
	SettingProxyName     = "proxy_name"
)

// secretSettingKeys lists settings whose Value column must be transparently
// encrypted at rest. Anything in this set is run through EncryptField on
// SetSetting and DecryptField on GetSetting.
var secretSettingKeys = map[string]bool{
	SettingThothOSAPIKey: true,
}

// AllSettingKeys enumerates every persisted setting key. The state-truth gate
// (internal/api/state_truth_test.go) iterates this slice to assert each key
// round-trips AND can be cleared, so a newly-added setting gets that coverage
// automatically instead of silently growing the surface untested. A new
// Setting* key MUST be appended here.
var AllSettingKeys = []string{
	"theme",
	SettingThothOSURL,
	SettingThothOSAPIKey,
	SettingProxyName,
	SettingDeviceAlertWaitSeconds,
	SettingDeviceFlapChanges,
	SettingDeviceFlapMinutes,
}

// ThothOSConfig represents the ThothOS connection settings
type ThothOSConfig struct {
	URL       string `json:"url"`
	APIKey    string `json:"apiKey"`
	ProxyName string `json:"proxyName"`
}

// GetThothOSConfig retrieves all ThothOS configuration from settings
func GetThothOSConfig(db *gorm.DB) (*ThothOSConfig, error) {
	config := &ThothOSConfig{}

	url, err := GetSetting(db, SettingThothOSURL)
	if err == nil {
		config.URL = url
	}

	apiKey, err := GetSetting(db, SettingThothOSAPIKey)
	if err == nil {
		config.APIKey = apiKey
	}

	proxyName, err := GetSetting(db, SettingProxyName)
	if err == nil {
		config.ProxyName = proxyName
	}

	return config, nil
}

// SetThothOSConfig saves all ThothOS configuration to settings
func SetThothOSConfig(db *gorm.DB, config *ThothOSConfig) error {
	if config.URL != "" {
		if err := SetSetting(db, SettingThothOSURL, config.URL); err != nil {
			return err
		}
	}

	if config.APIKey != "" {
		if err := SetSetting(db, SettingThothOSAPIKey, config.APIKey); err != nil {
			return err
		}
	}

	if config.ProxyName != "" {
		if err := SetSetting(db, SettingProxyName, config.ProxyName); err != nil {
			return err
		}
	}

	return nil
}

// ThothOSConfigUpdate is a PARTIAL, present-aware ThothOS config update: a nil
// pointer means "field omitted, leave unchanged"; a non-nil pointer (INCLUDING a
// pointer to "") means "set to this value". This distinction is what lets an
// operator CLEAR a field — the old string-only SetThothOSConfig treated empty as
// "skip", so clearing a field silently did nothing while the Save reported
// success.
type ThothOSConfigUpdate struct {
	URL       *string
	APIKey    *string
	ProxyName *string
}

// ApplyThothOSConfig writes only the fields that are PRESENT (non-nil pointer),
// verbatim — including an explicit empty string, which clears the setting. An
// omitted field (nil pointer) is left untouched. This is the correct fix for the
// "cleared field is silently dropped" bug: omit means unchanged, empty means
// clear.
func ApplyThothOSConfig(db *gorm.DB, upd ThothOSConfigUpdate) error {
	if upd.URL != nil {
		if err := SetSetting(db, SettingThothOSURL, *upd.URL); err != nil {
			return err
		}
	}
	if upd.APIKey != nil {
		if err := SetSetting(db, SettingThothOSAPIKey, *upd.APIKey); err != nil {
			return err
		}
	}
	if upd.ProxyName != nil {
		if err := SetSetting(db, SettingProxyName, *upd.ProxyName); err != nil {
			return err
		}
	}
	return nil
}

// GetThothOSURL retrieves the ThothOS URL setting
func GetThothOSURL(db *gorm.DB) string {
	url, err := GetSetting(db, SettingThothOSURL)
	if err != nil {
		return ""
	}
	return url
}

// SetThothOSURL sets the ThothOS URL setting
func SetThothOSURL(db *gorm.DB, url string) error {
	return SetSetting(db, SettingThothOSURL, url)
}

// GetThothOSAPIKey retrieves the ThothOS API key setting
func GetThothOSAPIKey(db *gorm.DB) string {
	apiKey, err := GetSetting(db, SettingThothOSAPIKey)
	if err != nil {
		return ""
	}
	return apiKey
}

// SetThothOSAPIKey sets the ThothOS API key setting
func SetThothOSAPIKey(db *gorm.DB, apiKey string) error {
	return SetSetting(db, SettingThothOSAPIKey, apiKey)
}

// GetProxyName retrieves the proxy name setting
func GetProxyName(db *gorm.DB) string {
	name, err := GetSetting(db, SettingProxyName)
	if err != nil {
		return ""
	}
	return name
}

// SetProxyName sets the proxy name setting
func SetProxyName(db *gorm.DB, name string) error {
	return SetSetting(db, SettingProxyName, name)
}

// ClearThothOSConfig removes all ThothOS configuration from settings.
//
// It returns the FIRST delete error it hits (wrapping the offending key) rather
// than swallowing every failure and hard-returning nil. The disconnect/logout
// teardown relies on this: if the saved URL or API key survives a failed delete
// (locked/busy SQLite, disk-full), the box auto-reconnects to the tenant the
// operator believed they severed on the next boot. The caller MUST surface a
// non-nil error instead of reporting "standalone mode".
func ClearThothOSConfig(db *gorm.DB) error {
	keys := []string{SettingThothOSURL, SettingThothOSAPIKey, SettingProxyName}
	for _, key := range keys {
		if err := db.Where("key = ?", key).Delete(&Settings{}).Error; err != nil {
			return fmt.Errorf("clearing ThothOS setting %q: %w", key, err)
		}
	}
	return nil
}

// HasThothOSConfig checks if ThothOS is configured in settings
func HasThothOSConfig(db *gorm.DB) bool {
	url := GetThothOSURL(db)
	apiKey := GetThothOSAPIKey(db)
	return url != "" && apiKey != ""
}

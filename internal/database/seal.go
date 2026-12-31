package database

import (
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// sealedColumns is every column that holds a secret, deleted rows included. A row with
// an owner came from ThothOS and can be had again.
var sealedColumns = []struct {
	table, where, owner string
	columns             []string
}{
	{"snmp_templates", "", "thoth_os_id", []string{"community", "username", "auth_password", "priv_password"}},
	{"proxy_config", "", "''", []string{"api_key", "webhook_secret"}},
	{"settings", "key = '" + models.SettingThothOSAPIKey + "'", "''", []string{"value"}},
}

// sealStoredSecrets encrypts, once, what an older version stored in plain text, and
// brings what another key sealed under the current one. When no key opens a login that
// came from ThothOS, all of those are dropped and it is asked for its settings again.
func sealStoredSecrets(db *gorm.DB) error {
	resealed, lost := 0, 0
	err := db.Transaction(func(tx *gorm.DB) error {
		for _, secret := range sealedColumns {
			for _, column := range secret.columns {
				var rows []struct {
					ID        int64
					Stored    string
					ThothOSID string `gorm:"column:owner"`
				}
				if err := tx.Table(secret.table).Select("rowid AS id, " + column + " AS stored, " + secret.owner + " AS owner").
					Where(column + " <> ''").Where(secret.where).Scan(&rows).Error; err != nil {
					return err
				}
				for _, row := range rows {
					sealed, readable, err := models.ResealField(row.Stored)
					if err != nil {
						return err
					}
					if !readable && row.ThothOSID != "" {
						lost++
					}
					if sealed == row.Stored {
						continue
					}
					if err := tx.Table(secret.table).Where("rowid = ?", row.ID).Update(column, sealed).Error; err != nil {
						return err
					}
					resealed++
				}
			}
		}
		if lost == 0 {
			return nil
		}
		if err := tx.Table("snmp_templates").Where("thoth_os_id <> ''").
			Updates(map[string]any{"community": "", "username": "", "auth_password": "", "priv_password": ""}).Error; err != nil {
			return err
		}
		return tx.Model(&models.ThothOSCopy{}).Where("version <> ''").Update("version", "").Error
	})
	if err != nil || resealed == 0 {
		return err
	}
	log.Info().Int("secrets", resealed).Msg("Encrypted the secrets stored in the database")
	// SQLite keeps what a row held before in its free space and its log until they are
	// written anew.
	if err := db.Exec("VACUUM").Error; err != nil {
		return err
	}
	return db.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error
}

package database

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"gorm.io/gorm"
)

// start opens the monitor's database the way the server does.
func start(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := Initialize()
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func stop(t *testing.T, db *gorm.DB) {
	t.Helper()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
}

// onDisk is everything SQLite left on the disk, its log and free space included.
func onDisk(t *testing.T, path string) string {
	t.Helper()
	files, err := filepath.Glob(path + "*")
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, file := range files {
		if strings.Contains(file, ".key") {
			continue
		}
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(content)
	}
	return all.String()
}

var stored = map[string]string{
	"community": "old-community-string", "username": "old-v3-user", "auth_password": "old-auth-pass", "priv_password": "v1:old-priv-pass",
}

// TestFirstStartSealsWhatWasPlain: an update over a database that held logins in plain text
// leaves none on the disk, and the same values to work with.
func TestFirstStartSealsWhatWasPlain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	t.Setenv("DB_PATH", path)
	t.Setenv(models.NETWORK_MONITOR_SECRET_KEY_ENV, "")

	db := start(t)
	template := models.SNMPTemplate{CompanyID: "c1", Name: "old", Version: "v3"}
	if err := db.Create(&template).Error; err != nil {
		t.Fatal(err)
	}
	for column, value := range stored { // as an older version wrote them
		if err := db.Table("snmp_templates").Where("id = ?", template.ID).Update(column, value).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec("INSERT INTO settings (key, value) VALUES (?, ?)", models.SettingThothOSAPIKey, "tk_old_plain_key").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE snmp_templates SET deleted_at = CURRENT_TIMESTAMP").Error; err != nil {
		t.Fatal(err)
	}
	stop(t, db)

	db = start(t)
	want := models.SNMPLogin{Community: "old-community-string", Username: "old-v3-user", AuthPassword: "old-auth-pass", PrivPassword: "v1:old-priv-pass"}
	var got models.SNMPTemplate
	if err := db.Unscoped().First(&got).Error; err != nil || got.Login() != want || models.GetThothOSAPIKey(db) != "tk_old_plain_key" {
		t.Errorf("after the update: %v, key %v", err, models.GetThothOSAPIKey(db) == "tk_old_plain_key")
	}
	stop(t, db)
	content := onDisk(t, path)
	for _, secret := range []string{"old-community-string", "old-v3-user", "old-auth-pass", "old-priv-pass", "tk_old_plain_key"} {
		if strings.Contains(content, secret) {
			t.Errorf("%q is still on the disk", secret)
		}
	}
	if key, err := os.Stat(path + ".key"); err != nil {
		t.Error(err)
	} else if runtime.GOOS != "windows" && key.Mode().Perm() != 0600 {
		t.Errorf("the key can be read by others: %v", key.Mode())
	}
}

// TestKeyOfOnesOwn: a key set later takes over from the one made on the first start, and
// without any that fits ThothOS is asked for the logins again.
func TestKeyOfOnesOwn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	t.Setenv("DB_PATH", path)
	t.Setenv(models.NETWORK_MONITOR_SECRET_KEY_ENV, "")
	db := start(t)
	template := models.SNMPTemplate{CompanyID: "c1", ThothOSID: "t2", Name: "x", Version: "v2c", Community: "the-string"}
	if err := db.Create(&template).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.ThothOSCopy{ID: 1, CompanyID: "c1", Version: "abc"}).Error; err != nil {
		t.Fatal(err)
	}
	stop(t, db)

	look := func(when string, wantLogin bool, wantVersion string) {
		t.Helper()
		db := start(t)
		defer stop(t, db)
		var got models.SNMPTemplate
		var copied models.ThothOSCopy
		if db.First(&got).Error != nil || db.First(&copied).Error != nil {
			t.Fatal("rows lost")
		}
		if (got.Community == "the-string") != wantLogin || got.HasLogin() != wantLogin || copied.Version != wantVersion {
			t.Errorf("%s: login readable %v, version %q", when, got.Community == "the-string", copied.Version)
		}
	}
	look("restarted", true, "abc")
	t.Setenv(models.NETWORK_MONITOR_SECRET_KEY_ENV, "a key of my own")
	look("with a key of one's own", true, "abc")
	if err := os.Remove(path + ".key"); err != nil {
		t.Fatal(err)
	}
	look("which now stands alone", true, "abc")
	t.Setenv(models.NETWORK_MONITOR_SECRET_KEY_ENV, "another one")
	look("with one that opens nothing", false, "")

	// Signed in again. One typed here that no key opens is lost, and takes nothing with it.
	db = start(t)
	if err := db.Model(&models.SNMPTemplate{}).Where("id = ?", template.ID).Update("thoth_os_id", "").Error; err != nil {
		t.Fatal(err)
	}
	lost := "v1:" + base64.StdEncoding.EncodeToString(make([]byte, 60))
	if err := db.Table("snmp_templates").Where("id = ?", template.ID).Update("community", lost).Error; err != nil {
		t.Fatal(err)
	}
	again := models.SNMPTemplate{CompanyID: "c1", ThothOSID: "t3", Name: "again", Version: "v2c", Community: "the-string"}
	if err := db.Create(&again).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.ThothOSCopy{}).Where("id = 1").Update("version", "def").Error; err != nil {
		t.Fatal(err)
	}
	stop(t, db)
	db = start(t)
	defer stop(t, db)
	var kept models.SNMPTemplate
	var copied models.ThothOSCopy
	if db.First(&kept, "id = ?", again.ID).Error != nil || db.First(&copied).Error != nil || kept.Community != "the-string" || copied.Version != "def" {
		t.Errorf("version %q, login readable %v", copied.Version, kept.Community == "the-string")
	}
}

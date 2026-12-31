package database

import (
	"path/filepath"
	"testing"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

// TestFirstStartWithDeviceEventsKeepsWhatWasReported: the 30 second report has told
// ThothOS already which devices are down, so the upgrade must not tell it again. A
// monitor that was never connected told nobody.
func TestFirstStartWithDeviceEventsKeepsWhatWasReported(t *testing.T) {
	for name, connected := range map[string]bool{"connected": true, "standalone": false} {
		t.Run(name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "old.db")), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if sqlDB, err := db.DB(); err == nil {
					sqlDB.Close()
				}
			})
			if err := runMigrations(db); err != nil {
				t.Fatal(err)
			}
			// The database as the version before left it.
			if err := db.Migrator().DropTable(&models.DeviceEvent{}, &models.DeviceEventState{}); err != nil {
				t.Fatal(err)
			}
			for _, d := range []models.Device{
				{ID: "down", Hostname: "a", IPAddress: "192.0.2.1", Status: "down", ICMPEnabled: true},
				{ID: "up", Hostname: "b", IPAddress: "192.0.2.2", Status: "up", ICMPEnabled: true},
				{ID: "new", Hostname: "c", IPAddress: "192.0.2.3", Status: "unknown", ICMPEnabled: true},
			} {
				if err := db.Create(&d).Error; err != nil {
					t.Fatal(err)
				}
			}
			if connected {
				if err := models.SetThothOSConfig(db, &models.ThothOSConfig{URL: "https://example.com", APIKey: "tk_test"}); err != nil {
					t.Fatal(err)
				}
			}

			for range 2 { // the second start changes nothing
				if err := runMigrations(db); err != nil {
					t.Fatal(err)
				}
			}

			var states []models.DeviceEventState
			if err := db.Find(&states).Error; err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, s := range states {
				got[s.DeviceID] = s.State
			}
			if !connected && len(got) != 0 {
				t.Fatalf("states = %v, want none", got)
			}
			if connected && (len(got) != 2 || got["down"] != "down" || got["up"] != "up") {
				t.Fatalf("states = %v, want the two that were reported", got)
			}
		})
	}
}

// TestADeviceWithoutANodeCanBeAdded: with the settings Initialize opens the database
// with, which enforce foreign keys, and through the seed a fresh install starts with.
func TestADeviceWithoutANodeCanBeAdded(t *testing.T) {
	t.Setenv("DB_PATH", filepath.Join(t.TempDir(), "fresh.db"))
	db, err := Initialize()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	if err := SeedDefaults(db); err != nil {
		t.Fatalf("seed a fresh install: %v", err)
	}
	device := models.Device{Hostname: "Router 1", IPAddress: "192.0.2.1", ICMPEnabled: true}
	if err := db.Create(&device).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&device, "id = ?", device.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Save(&device).Error; err != nil { // as the edit form does
		t.Fatal(err)
	}
}

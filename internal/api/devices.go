package api

import (
	"net/http"
	"strings"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/server"
	"github.com/gin-gonic/gin"
)

// listDevices returns devices (paginated) as the HTML table fragment.
func listDevices(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		writeDeviceListHTML(c, srv)
	}
}

// writeDeviceListHTML renders the company-scoped devices table as an HTML
// fragment. It is the single renderer shared by the list endpoint AND the
// create/update form handlers, so an htmx form swaps the freshly-updated table
// straight back into #devices-table.
func writeDeviceListHTML(c *gin.Context, srv *server.Server) {
	{
		limit, offset := Page(c)
		var devices []models.Device

		// Tenant scoping: in standalone mode this is a no-op; otherwise
		// the result is filtered to the caller's CompanyID.
		result := scopeByCompany(c, srv.DB).Preload("SNMPTemplate").
			Limit(limit).Offset(offset).Find(&devices)

		if result.Error != nil {
			c.Data(http.StatusOK, "text/html", []byte(`<p style="color: var(--danger);">Error loading devices</p>`))
			return
		}

		if len(devices) == 0 {
			c.Data(http.StatusOK, "text/html", []byte(`
				<div style="text-align: center; padding: 40px; color: var(--text-secondary);">
					<h3>No Devices Found</h3>
					<p>Click the Add Device button above to add your first device</p>
				</div>
			`))
			return
		}

		connected := installedThothOSOrigin(srv.DB) != ""

		// Build HTML table
		html := `
		<table style="width: 100%; border-collapse: collapse;">
			<thead>
				<tr style="border-bottom: 2px solid var(--border);">
					<th style="padding: 12px; text-align: left; color: var(--text-secondary);">Hostname</th>
					<th style="padding: 12px; text-align: left; color: var(--text-secondary);">IP Address / FQDN</th>
					<th style="padding: 12px; text-align: left; color: var(--text-secondary);">Type</th>
					<th style="padding: 12px; text-align: left; color: var(--text-secondary);">Location</th>
					<th style="padding: 12px; text-align: center; color: var(--text-secondary);">Status</th>
					<th style="padding: 12px; text-align: left; color: var(--text-secondary);">Last Seen</th>
					<th style="padding: 12px; text-align: center; color: var(--text-secondary);">Actions</th>
				</tr>
			</thead>
			<tbody>`

		for _, device := range devices {
			statusColor := "var(--text-secondary)"
			statusText := device.Status
			if device.Status == "up" {
				statusColor = "var(--success)"
			} else if device.Status == "down" {
				statusColor = "var(--danger)"
			}

			lastSeen := "Never"
			if device.LastSeen != nil {
				lastSeen = device.LastSeen.Format("2006-01-02 15:04")
			}

			// Escape all user-provided data to prevent XSS. Use the package
			// helpers so every emit site shares one escaping policy.
			safeHostname := hesc(device.Hostname)
			safeIPAddress := hesc(device.IPAddress)
			safeDeviceType := hesc(device.DeviceType)
			safeLocation := hesc(device.Location)
			safeStatus := hesc(statusText)
			safeID := hesc(device.ID)
			// JS string contexts need stricter escaping than HTML; e.g.
			// hostname `O'Brien` would break out of a single-quoted JS arg
			// even after HTML-escaping.
			jsID := jsStringEscape(device.ID)
			jsHostname := jsStringEscape(device.Hostname)
			change := `<button onclick="showEditDeviceForm('` + jsID + `')" class="btn btn-secondary" style="padding: 4px 8px; font-size: 12px; margin-right: 5px;">Edit</button>
						<button onclick="deleteDevice('` + jsID + `', '` + jsHostname + `')" class="btn btn-secondary" style="padding: 4px 8px; font-size: 12px; background: var(--danger);">Delete</button>`
			if connected && device.ThothOSID != "" {
				change = `<span title="` + errFollowsThothOS + `" style="font-size: 12px; color: var(--text-secondary);">Set in ThothOS</span>`
			}

			html += `
				<tr style="border-bottom: 1px solid var(--border);">
					<td style="padding: 12px; color: var(--text-primary);">` + safeHostname + `</td>
					<td style="padding: 12px; color: var(--text-primary);">` + safeIPAddress + `</td>
					<td style="padding: 12px; color: var(--text-primary);">` + safeDeviceType + `</td>
					<td style="padding: 12px; color: var(--text-primary);">` + safeLocation + `</td>
					<td style="padding: 12px; text-align: center;">
						<span style="padding: 4px 12px; background: ` + statusColor + `; color: white; border-radius: 12px; font-size: 12px; font-weight: bold; text-transform: uppercase;">` + safeStatus + `</span>
					</td>
					<td style="padding: 12px; color: var(--text-secondary);">` + lastSeen + `</td>
					<td style="padding: 12px; text-align: center;">
						<a href="/visualize?device=` + safeID + `" class="btn btn-primary" style="padding: 4px 8px; font-size: 12px; margin-right: 5px; text-decoration: none;">View</a>
						` + change + `
					</td>
				</tr>`
		}

		html += `
			</tbody>
		</table>`

		c.Data(http.StatusOK, "text/html", []byte(html))
	}
}

// applyDeviceForm populates an (existing or zero) Device from an
// x-www-form-urlencoded submission — the field names the devices.html add/edit
// forms actually send. An absent checkbox means "unchecked" (browsers omit
// unchecked checkboxes from the body).
func applyDeviceForm(c *gin.Context, device *models.Device) {
	device.Hostname = strings.TrimSpace(c.PostForm("hostname"))
	device.IPAddress = strings.TrimSpace(c.PostForm("ip_address"))
	device.DeviceType = c.PostForm("device_type")
	device.Location = c.PostForm("location")
	device.Description = c.PostForm("description")
	device.ICMPEnabled = c.PostForm("icmp_enabled") != ""
	device.ICMPInterval = formInt(c.PostForm("icmp_interval"), 60)
}

// normalizeDeviceStatus keeps Device.Status HONEST about what is actually being
// monitored. Device.Status is written only by the collectors (ICMP loss-based,
// SNMP reachability-based); a device with NO enabled collector has nothing
// polling it, so any persisted 'up'/'down' is a frozen last-known value the
// dashboard "devices up/down" counters would present as live truth. When a
// device is created or edited into a state with no enabled collector, reset it
// to 'unknown' so it drops out of the up/down counts instead of lying green
// forever. A device that still has an enabled collector is left alone — the next
// poll cycle refreshes it — so a still-monitored device does not flicker off.
func normalizeDeviceStatus(device *models.Device) {
	if !device.ICMPEnabled && !device.SNMPEnabled {
		device.Status = "unknown"
	}
}

// createDevice creates a new device. It serves both the JSON API (JSON body ->
// JSON response) and the htmx add-device form (url-encoded body -> the refreshed
// devices-table HTML fragment). Before this split the form's url-encoded body
// hit ShouldBindJSON and 400'd with no visible error — a silent UI failure.
func createDevice(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		// htmx / browser form submission.
		if !isJSONRequest(c) {
			var device models.Device
			applyDeviceForm(c, &device)
			if device.Hostname == "" || device.IPAddress == "" {
				c.Data(http.StatusOK, "text/html",
					[]byte(`<p style="color: var(--danger);">Hostname and IP Address / FQDN are required.</p>`))
				return
			}
			device.Status = "unknown"
			device.CompanyID = companyIDForWrite(c, "")
			if err := srv.DB.Create(&device).Error; err != nil {
				c.Data(http.StatusOK, "text/html",
					[]byte(`<p style="color: var(--danger);">Error creating device</p>`))
				return
			}
			wireDeviceIntoCollectors(srv.DB, &device)
			// Return the fresh table so htmx swaps it into #devices-table.
			writeDeviceListHTML(c, srv)
			return
		}

		// JSON API client.
		var device models.Device
		if err := c.ShouldBindJSON(&device); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		// Set initial status
		device.Status = "unknown"
		device.ThothOSID = "" // only a pull says what is ThothOS's
		device.SNMPTemplate = nil

		// Stamp the authenticated tenant so the device is visible to the same
		// company-scoped reads (listDevices/scopeByCompany); never trust a
		// client-asserted CompanyID in the body.
		device.CompanyID = companyIDForWrite(c, device.CompanyID)

		if err := srv.DB.Create(&device).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		// Start polling immediately (fixes the "first-run path polls nothing"
		// gap where a device was only monitored after a process restart).
		wireDeviceIntoCollectors(srv.DB, &device)

		c.JSON(http.StatusCreated, gin.H{"device": device})
	}
}

// getDevice returns a single device by ID
func getDevice(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		var device models.Device

		result := srv.DB.Preload("SNMPTemplate").First(&device, "id = ?", id)

		if result.Error != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Device not found"})
			return
		}

		c.JSON(http.StatusOK, gin.H{"device": device})
	}
}

// updateDevice updates an existing device. Like createDevice it serves both
// the JSON API and the htmx edit-device form (url-encoded -> refreshed table
// fragment).
func updateDevice(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		var device models.Device

		// Check if device exists
		if err := srv.DB.First(&device, "id = ?", id).Error; err != nil {
			if !isJSONRequest(c) {
				c.Data(http.StatusOK, "text/html",
					[]byte(`<p style="color: var(--danger);">Device not found</p>`))
				return
			}
			c.JSON(http.StatusNotFound, gin.H{"error": "Device not found"})
			return
		}

		if followsThothOS(srv.DB, device.ThothOSID) {
			if !isJSONRequest(c) {
				c.Data(http.StatusOK, "text/html", []byte(`<p style="color: var(--danger);">`+errFollowsThothOS+`</p>`))
				return
			}
			c.JSON(http.StatusConflict, gin.H{"error": errFollowsThothOS})
			return
		}
		thothosID := device.ThothOSID
		if device.OwnSettings != "" {
			// Made here, and changed here while ThothOS has no say: this is how it is set now.
			device.ThothOSID, device.OwnSettings, thothosID = "", "", ""
		}

		// htmx / browser form submission.
		if !isJSONRequest(c) {
			applyDeviceForm(c, &device)
			if device.Hostname == "" || device.IPAddress == "" {
				c.Data(http.StatusOK, "text/html",
					[]byte(`<p style="color: var(--danger);">Hostname and IP Address / FQDN are required.</p>`))
				return
			}
			// A device edited to have no enabled collector must not keep a live
			// status the dashboard counts (nothing polls it anymore).
			normalizeDeviceStatus(&device)
			if err := srv.DB.Save(&device).Error; err != nil {
				c.Data(http.StatusOK, "text/html",
					[]byte(`<p style="color: var(--danger);">Error saving device</p>`))
				return
			}
			unwireDeviceFromCollectors(device.ID)
			wireDeviceIntoCollectors(srv.DB, &device)
			writeDeviceListHTML(c, srv)
			return
		}

		// JSON API client.
		if err := c.ShouldBindJSON(&device); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		device.ThothOSID = thothosID // only a pull says what is ThothOS's
		// Read from its own row: the one an earlier answer held comes back without its login.
		device.SNMPTemplate = nil

		// A device edited to have no enabled collector must not keep a live
		// status the dashboard counts (nothing polls it anymore).
		normalizeDeviceStatus(&device)

		// Update device
		if err := srv.DB.Save(&device).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		// Re-wire the live collectors to reflect the edit: drop the old
		// registration and re-add per the (possibly changed) enabled protocols,
		// interval, or SNMP template. Without this a UI edit only took effect
		// after a restart.
		unwireDeviceFromCollectors(device.ID)
		wireDeviceIntoCollectors(srv.DB, &device)

		c.JSON(http.StatusOK, gin.H{"device": device})
	}
}

// deleteDevice deletes a device (soft delete)
func deleteDevice(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		var device models.Device

		// Check if device exists
		if err := srv.DB.First(&device, "id = ?", id).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Device not found"})
			return
		}

		if followsThothOS(srv.DB, device.ThothOSID) {
			c.JSON(http.StatusConflict, gin.H{"error": errFollowsThothOS})
			return
		}

		// Soft delete
		if err := srv.DB.Delete(&device).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		// Stop polling the deleted device on the live collectors immediately.
		unwireDeviceFromCollectors(id)

		c.JSON(http.StatusOK, gin.H{"message": "Device deleted successfully"})
	}
}

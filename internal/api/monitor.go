package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/middleware"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/server"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/templates"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// MonitoringConfig holds all monitoring configuration from ThothOS
type MonitoringConfig struct {
	ICMPMonitoringTemplates []thothos.ICMPMonitoringTemplate `json:"icmpMonitoringTemplates"`
	ICMPPollingTemplates    []thothos.ICMPPollingTemplate    `json:"icmpPollingTemplates"`
	OIDs                    []thothos.OID                    `json:"oids"`
	ZabbixTemplateOIDs      []templates.ParsedOID            `json:"zabbixTemplateOids"`
	ZabbixTemplates         []templates.TemplateInfo         `json:"zabbixTemplates"`
	SNMPv2Communities       []thothos.SNMPv2Community        `json:"snmpv2Communities"`
	SNMPv3Communities       []thothos.SNMPv3Community        `json:"snmpv3Communities"`
	SNMPv2Templates         []thothos.SNMPv2Template         `json:"snmpv2Templates"`
	SNMPv3Templates         []thothos.SNMPv3Template         `json:"snmpv3Templates"`
	SNMPv2PollingTemplates  []thothos.SNMPv2PollingTemplate  `json:"snmpv2PollingTemplates"`
	SNMPv3PollingTemplates  []thothos.SNMPv3PollingTemplate  `json:"snmpv3PollingTemplates"`
}

// RegisterMonitorRoutes registers monitoring API routes
func RegisterMonitorRoutes(router *gin.RouterGroup, srv *server.Server) {
	monitor := router.Group("/monitor")
	{
		monitor.GET("", getMonitoringData(srv))
		monitor.GET("/icmp/monitoring", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"templates": c.ICMPTemplates} }))
		monitor.GET("/icmp/polling", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"templates": c.ICMPPollingTemplates} }))
		monitor.GET("/snmp/oids", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"oids": c.OIDs} }))
		monitor.GET("/snmp/v2/templates", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"templates": c.SNMPv2Templates} }))
		monitor.GET("/snmp/v3/templates", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"templates": c.SNMPv3Templates} }))
		monitor.GET("/snmp/v2/polling", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"templates": c.SNMPv2PollingTemplates} }))
		monitor.GET("/snmp/v3/polling", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"templates": c.SNMPv3PollingTemplates} }))
		monitor.POST("/sync", syncFromThothOS(srv))
	}
}

// getMonitoringData returns all monitoring configuration: the monitor's own copy of what
// ThothOS has set up, and the OIDs of the Zabbix templates that came with the monitor.
func getMonitoringData(srv *server.Server) gin.HandlerFunc {
	return fromConfig(srv, func(pulled *thothos.MonitorConfig) gin.H {
		config := MonitoringConfig{
			ICMPMonitoringTemplates: pulled.ICMPTemplates,
			ICMPPollingTemplates:    pulled.ICMPPollingTemplates,
			OIDs:                    pulled.OIDs,
			SNMPv2Communities:       pulled.SNMPv2Settings,
			SNMPv3Communities:       pulled.SNMPv3Settings,
			SNMPv2Templates:         pulled.SNMPv2Templates,
			SNMPv3Templates:         pulled.SNMPv3Templates,
			SNMPv2PollingTemplates:  pulled.SNMPv2PollingTemplates,
			SNMPv3PollingTemplates:  pulled.SNMPv3PollingTemplates,
		}

		// Load Zabbix template OIDs from local templates directory
		templateList, err := templates.ScanTemplatesDirectory(filepath.Join(".", "templates", "snmp"))
		if err != nil {
			log.Warn().Err(err).Msg("Failed to scan Zabbix templates directory")
			return gin.H{"data": config, "warnings": []string{"Zabbix templates: " + err.Error()}}
		}
		config.ZabbixTemplates = templateList
		// Collect all OIDs from templates and deduplicate
		var allOIDs []templates.ParsedOID
		for _, t := range templateList {
			allOIDs = append(allOIDs, t.OIDs...)
		}
		config.ZabbixTemplateOIDs = templates.DeduplicateOIDs(allOIDs)
		return gin.H{"data": config}
	})
}

// fromConfig answers from the monitor's own copy of its settings, so a page works while
// ThothOS can't be reached, and says how old the copy is. The copy holds no login.
func fromConfig(srv *server.Server, answer func(*thothos.MonitorConfig) gin.H) gin.HandlerFunc {
	return func(c *gin.Context) {
		auth := middleware.GetGlobalAuthContext()
		stored, err := loadThothOSCopy(srv.DB)
		var config thothos.MonitorConfig
		if err == nil && stored != nil {
			err = json.Unmarshal([]byte(stored.Config), &config)
		}
		if err != nil {
			log.Error().Err(err).Msg("The stored settings from ThothOS can't be read")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "The settings stored on this monitor can't be read"})
			return
		}
		if stored == nil || auth != nil && auth.CompanyID != stored.CompanyID {
			message := "Not connected to ThothOS"
			if auth != nil {
				message = "The settings from ThothOS have not arrived yet"
			}
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": message, "isConnected": auth != nil})
			return
		}
		if stored.LoginsDeletedAt != nil {
			for i := range config.SNMPv2Settings {
				config.SNMPv2Settings[i].Saved = false
			}
			for i := range config.SNMPv3Settings {
				config.SNMPv3Settings[i].Saved = false
			}
		}
		response := answer(&config)
		response["isConnected"] = auth != nil
		response["companyId"] = stored.CompanyID
		response["settings"] = gin.H{
			"version":         stored.Version,
			"takenAt":         stored.TakenAt,
			"confirmedAt":     stored.ConfirmedAt,
			"loginsDeletedAt": stored.LoginsDeletedAt,
			"missing":         config.Missing,
		}
		c.JSON(http.StatusOK, response)
	}
}

// syncFromThothOS asks ThothOS for the settings now, instead of at the next heartbeat, and
// says what was taken over.
func syncFromThothOS(srv *server.Server) gin.HandlerFunc {
	return func(c *gin.Context) {
		authCtx := middleware.GetGlobalAuthContext()
		if authCtx == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": "Not connected to ThothOS",
			})
			return
		}

		client, err := getThothOSClient(srv)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "Failed to connect to ThothOS",
			})
			return
		}
		client.SetProxyID(authCtx.ProxyID)

		result, err := syncConfig(srv.DB, client)
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{
				"error": "The settings could not be taken from ThothOS: " + err.Error(),
			})
			return
		}
		logApplyResult(result)
		c.JSON(http.StatusOK, gin.H{"success": true, "applied": result})
	}
}

// monitorPage renders the Monitor page
func monitorPage(c *gin.Context) {
	c.HTML(http.StatusOK, "monitor.html", gin.H{
		"title": "Monitor - Network Monitor",
	})
}

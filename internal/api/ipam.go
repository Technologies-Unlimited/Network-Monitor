package api

import (
	"errors"
	"net/http"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/server"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/gin-gonic/gin"
)

// RegisterIPAMRoutes registers IPAM API routes
func RegisterIPAMRoutes(router *gin.RouterGroup, srv *server.Server) {
	ipam := router.Group("/ipam")
	{
		ipam.GET("", getIPAMData(srv))
		ipam.GET("/supernets", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"supernets": c.Supernets} }))
		ipam.GET("/subnets", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"subnets": c.Subnets} }))
		ipam.GET("/pools", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"pools": c.Pools} }))
		ipam.GET("/addresses", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"addresses": c.IPAddresses} }))
		ipam.GET("/vlans", fromConfig(srv, func(c *thothos.MonitorConfig) gin.H { return gin.H{"vlans": c.VLANs} }))
		ipam.POST("/sync", syncFromThothOS(srv))
	}
}

// getThothOSClient creates a ThothOS client from saved config
func getThothOSClient(srv *server.Server) (*thothos.Client, error) {
	// First try to get from settings
	config, _ := models.GetThothOSConfig(srv.DB)
	if config.URL != "" && config.APIKey != "" {
		client := thothos.NewClient(config.URL, config.APIKey)
		_, err := client.ValidateAPIKey()
		if err != nil {
			return nil, err
		}
		return client, nil
	}

	// Fall back to legacy ProxyConfig
	savedConfig, err := LoadConfigOnStartup(srv.DB)
	if err != nil {
		return nil, err
	}
	if savedConfig == nil {
		return nil, errors.New("this monitor has no ThothOS sign-in")
	}

	client := thothos.NewClient(savedConfig.ThothOSURL, savedConfig.APIKey)
	_, err = client.ValidateAPIKey()
	if err != nil {
		return nil, err
	}
	return client, nil
}

// getIPAMData returns the IPAM plan of the business from the monitor's own copy.
func getIPAMData(srv *server.Server) gin.HandlerFunc {
	return fromConfig(srv, func(config *thothos.MonitorConfig) gin.H {
		return gin.H{"data": config.IPAMConfig}
	})
}

// ipamPage renders the IPAM page
func ipamPage(c *gin.Context) {
	c.HTML(http.StatusOK, "ipam.html", gin.H{
		"title": "IPAM - Network Monitor",
	})
}

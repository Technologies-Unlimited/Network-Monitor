package thothos

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// MonitorConfig is everything ThothOS has set up for this monitor (ThothOS#8558). It is
// pulled once and kept (models.ThothOSCopy); the heartbeat says when it has changed.
type MonitorConfig struct {
	OIDs                   []OID                    `json:"oids"`
	SNMPv2Settings         []SNMPv2Community        `json:"snmpv2Settings"`
	SNMPv3Settings         []SNMPv3Community        `json:"snmpv3Settings"`
	SNMPv2Templates        []SNMPv2Template         `json:"snmpv2Templates"`
	SNMPv3Templates        []SNMPv3Template         `json:"snmpv3Templates"`
	SNMPv2PollingTemplates []SNMPv2PollingTemplate  `json:"snmpv2PollingTemplates"`
	SNMPv3PollingTemplates []SNMPv3PollingTemplate  `json:"snmpv3PollingTemplates"`
	ICMPTemplates          []ICMPMonitoringTemplate `json:"icmpTemplates"`
	ICMPPollingTemplates   []ICMPPollingTemplate    `json:"icmpPollingTemplates"`
	IPAMConfig
	Devices []ConfigDevice `json:"devices"`
	// Missing names the parts this monitor's key may not have: snmp, icmp, ipam,
	// inventory or logins. An empty list there says nothing about ThothOS.
	Missing []string `json:"missing"`
}

// ConfigDevice is one device this monitor polls, with the times and limits of its own
// templates. Nil for what is not set, and then the monitor's own setting counts.
type ConfigDevice struct {
	ID      string      `json:"id"` // outlives a rename and a new address
	Name    string      `json:"name"`
	Address string      `json:"address"`
	Ping    *ConfigPing `json:"ping"` // nil: not pinged
	SNMP    *ConfigSNMP `json:"snmp"` // nil: not polled over SNMP
	Limits  struct {
		LatencyMs        *float64 `json:"latencyMs"`
		PacketLossPct    *float64 `json:"packetLossPct"`
		DownAfterSeconds *float64 `json:"downAfterSeconds"`
	} `json:"limits"`
}

// ConfigPing is how a device is pinged.
type ConfigPing struct {
	IntervalSeconds *float64 `json:"intervalSeconds"`
	TimeoutSeconds  *float64 `json:"timeoutSeconds"`
	Retries         *float64 `json:"retries"`
}

// ConfigSNMP is how a device is polled over SNMP.
type ConfigSNMP struct {
	TemplateID      string   `json:"templateId"`
	IntervalSeconds *float64 `json:"intervalSeconds"`
	TimeoutSeconds  *float64 `json:"timeoutSeconds"`
	Retries         *float64 `json:"retries"`
}

// Lacks reports whether the key may not have a part of the configuration.
func (c *MonitorConfig) Lacks(part string) bool {
	for _, missing := range c.Missing {
		if missing == part {
			return true
		}
	}
	return false
}

// WithoutLogins returns the configuration with each login taken out and marked saved.
func (c MonitorConfig) WithoutLogins() MonitorConfig {
	v2 := make([]SNMPv2Community, len(c.SNMPv2Settings))
	for i, login := range c.SNMPv2Settings {
		v2[i] = SNMPv2Community{ID: login.ID, CommunityName: login.CommunityName, Saved: login.ReadCommunity != ""}
	}
	v3 := make([]SNMPv3Community, len(c.SNMPv3Settings))
	for i, login := range c.SNMPv3Settings {
		v3[i] = SNMPv3Community{
			ID: login.ID, CommunityName: login.CommunityName, AuthMethod: login.AuthMethod,
			EncryptionMethod: login.EncryptionMethod, Saved: login.UserName != "",
		}
	}
	c.SNMPv2Settings, c.SNMPv3Settings = v2, v3
	return c
}

var (
	// ErrConfigUnknown means this ThothOS is from before it could hand out its settings.
	ErrConfigUnknown = errors.New("this ThothOS does not hand out its settings yet; update ThothOS")
	// ErrPlainHTTP means the settings were not asked for: the logins among them would
	// cross the network in the open.
	ErrPlainHTTP = errors.New("ThothOS is reached over plain HTTP, so its settings, device logins included, are not asked for; use an https address")
)

// configPullTries bounds how often one pull starts over because the settings changed
// between two of its pages. The next heartbeat asks again.
const configPullTries = 3

// PullMonitorConfig asks ThothOS for everything it has set up for this monitor. held is
// the version the monitor has. The config is nil when that is still the current one, and
// otherwise complete: every page of one version.
func (c *Client) PullMonitorConfig(held string) (version string, config *MonitorConfig, err error) {
	if c.proxyID == "" {
		return "", nil, errors.New("proxy not registered, cannot ask for its settings")
	}
	if !loginsMayTravel(c.baseURL) {
		return "", nil, ErrPlainHTTP
	}
	for range configPullTries {
		version, config, err = c.pullConfigOnce(held)
		if !errors.Is(err, errConfigMoved) {
			break
		}
	}
	return version, config, err
}

var errConfigMoved = errors.New("the settings changed in ThothOS while they were pulled")

type configPage struct {
	Version string         `json:"version"`
	Changed bool           `json:"changed"`
	Config  *MonitorConfig `json:"config"`
	Next    string         `json:"next"`
}

func (c *Client) pullConfigOnce(held string) (string, *MonitorConfig, error) {
	first, err := c.pullConfigPage(held, "")
	if err != nil {
		return "", nil, err
	}
	if !first.Changed {
		return first.Version, nil, nil
	}
	config := first.Config
	for after := first.Next; after != ""; {
		page, err := c.pullConfigPage(held, after)
		if err != nil {
			return "", nil, err
		}
		if page.Version != first.Version {
			return "", nil, errConfigMoved
		}
		if page.Next == after {
			return "", nil, errors.New("unexpected response format: the same page twice")
		}
		config.IPAddresses = append(config.IPAddresses, page.Config.IPAddresses...)
		after = page.Next
	}
	log.Info().Str("version", first.Version).Int("devices", len(config.Devices)).
		Int("ipAddresses", len(config.IPAddresses)).Strs("missing", config.Missing).
		Msg("Pulled the settings from ThothOS")
	return first.Version, config, nil
}

func (c *Client) pullConfigPage(held, after string) (*configPage, error) {
	query := `mutation pullMonitorConfig($proxyId: String!, $heldVersion: String, $after: String) {
		pullMonitorConfig(proxyId: $proxyId, heldVersion: $heldVersion, after: $after) {
			version
			changed
			config
			next
		}
	}`
	variables := map[string]interface{}{"proxyId": c.proxyID}
	if held != "" {
		variables["heldVersion"] = held
	}
	if after != "" {
		variables["after"] = after
	}
	var answer struct {
		Data struct {
			Page *configPage `json:"pullMonitorConfig"`
		} `json:"data"`
	}
	refusal, err := c.post("network-administration/proxy", query, variables, true, &answer)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(refusal.Error, "Operation pullMonitorConfig not supported") {
		return nil, ErrConfigUnknown
	}
	if err := refusal.asError(); err != nil {
		return nil, err
	}
	page := answer.Data.Page
	if page == nil || page.Version == "" || page.Changed && page.Config == nil {
		return nil, fmt.Errorf("unexpected response format for the settings")
	}
	return page, nil
}

// loginsMayTravel reports whether device logins may come from this address: over HTTPS, or
// from this machine itself, where a test runs.
func loginsMayTravel(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

// Duration converts a ThothOS TimeInterval to a Duration.
func (ti TimeInterval) Duration() time.Duration {
	return time.Duration((ti.Days*24*3600 + ti.Hours*3600 + ti.Minutes*60 + ti.Seconds) * float64(time.Second))
}

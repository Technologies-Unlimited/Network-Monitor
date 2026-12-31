package thothos

import "time"

// ApiKeyValidationResponse is the response from /api/auth/api-key/validate
type ApiKeyValidationResponse struct {
	Valid       bool     `json:"valid"`
	CompanyID   string   `json:"companyId,omitempty"`
	ApiKeyID    string   `json:"apiKeyId,omitempty"`
	Name        string   `json:"name,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	ProxyID     string   `json:"proxyId,omitempty"`
	ExpiresAt   string   `json:"expiresAt,omitempty"`
	Error       string   `json:"error,omitempty"`
	// Refused: ThothOS itself says that it does not accept this key (not that it is busy,
	// or that the plan does not include it).
	Refused bool `json:"-"`
}

// ProxyConfig represents the proxy configuration from ThothOS
type ProxyConfig struct {
	ID            string     `json:"_id"`
	CompanyID     string     `json:"companyId"`
	SupernetID    string     `json:"supernetId"`
	SubnetID      string     `json:"subnetId"`
	ProxyName     string     `json:"proxyName"`
	ProxyStatus   string     `json:"proxyStatus"`
	Description   string     `json:"description"`
	IPAddress     string     `json:"ipAddress,omitempty"`
	Port          int        `json:"port,omitempty"`
	CallbackURL   string     `json:"callbackUrl,omitempty"`
	Version       string     `json:"version,omitempty"`
	LastHeartbeat *time.Time `json:"lastHeartbeat,omitempty"`
	ApiKeyID      string     `json:"apiKeyId,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
	// CurrentConfigVersion is in the answer to a heartbeat: the version a pull would give
	// now (PullMonitorConfig). Empty from a ThothOS that is older than that.
	CurrentConfigVersion string `json:"currentConfigVersion,omitempty"`
}

// ================================
// Time Interval for polling configurations
// ================================

// Every number ThothOS stores may be a fraction, so the settings below read them as such.

// TimeInterval represents a time duration broken into components
type TimeInterval struct {
	Days    float64 `json:"days"`
	Hours   float64 `json:"hours"`
	Minutes float64 `json:"minutes"`
	Seconds float64 `json:"seconds"`
}

// ================================
// ICMP Types from ThothOS
// ================================

// ICMPMonitoringTemplate from ThothOS (threshold configuration)
type ICMPMonitoringTemplate struct {
	ID                      string   `json:"_id"`
	TemplateName            string   `json:"templateName"`
	TemplateDescription     string   `json:"templateDescription"`
	ICMPLossThreshold       float64  `json:"icmpLossThreshold"`
	ICMPLatencyThreshold    float64  `json:"icmpLatencyThreshold"`
	NetworkInventoryIDs     []string `json:"networkInventoryIds,omitempty"`
	LinkedPollingTemplateID string   `json:"linkedPollingTemplateId,omitempty"`
}

// ICMPPollingTemplate from ThothOS (polling frequency configuration)
type ICMPPollingTemplate struct {
	ID               string       `json:"_id"`
	ICMPTemplateID   string       `json:"icmpTemplateId"`
	Name             string       `json:"name"`
	Description      string       `json:"description"`
	Frequency        float64      `json:"frequency"`
	Timeout          float64      `json:"timeout"`
	Retries          float64      `json:"retries"`
	PollingFrequency TimeInterval `json:"pollingFrequency"`
	DowntimeTrigger  TimeInterval `json:"downtimeTrigger"`
}

// ================================
// SNMP Types from ThothOS
// ================================

// OID from ThothOS
type OID struct {
	ID             string `json:"_id"`
	CompanyID      string `json:"companyId"`
	OIDName        string `json:"oidName"`
	OID            string `json:"oid"`
	Description    string `json:"description"`
	ManufacturerID string `json:"manufacturerId,omitempty"`
	ModelID        string `json:"modelId,omitempty"`
	ProductID      string `json:"productId,omitempty"`
}

// SNMPv2Community from ThothOS: one SNMP v2 login that a template uses.
type SNMPv2Community struct {
	ID            string `json:"_id"`
	CommunityName string `json:"communityName"`
	ReadCommunity string `json:"readCommunity,omitempty"`
	// Saved stands in for the login once it has been taken out (WithoutLogins).
	Saved bool `json:"saved,omitempty"`
}

// SNMPv3Community from ThothOS: one SNMP v3 login that a template uses.
type SNMPv3Community struct {
	ID                 string `json:"_id"`
	CommunityName      string `json:"communityName"`
	UserName           string `json:"userName,omitempty"`
	AuthMethod         string `json:"authMethod"`
	AuthPassword       string `json:"authPassword,omitempty"`
	EncryptionMethod   string `json:"encryptionMethod"`
	EncryptionPassword string `json:"encryptionPassword,omitempty"`
	Saved              bool   `json:"saved,omitempty"`
}

// SNMPv2Template from ThothOS (monitoring template)
type SNMPv2Template struct {
	ID                      string   `json:"_id"`
	TemplateName            string   `json:"templateName"`
	Description             string   `json:"description"`
	SNMPv2SettingID         string   `json:"snmpv2SettingId"`
	OIDIDs                  []string `json:"oidIds,omitempty"`
	NetworkInventoryIDs     []string `json:"networkInventoryIds,omitempty"`
	LinkedPollingTemplateID string   `json:"linkedPollingTemplateId,omitempty"`
}

// SNMPv3Template from ThothOS (monitoring template)
type SNMPv3Template struct {
	ID                      string   `json:"_id"`
	TemplateName            string   `json:"templateName"`
	Description             string   `json:"description"`
	SNMPv3SettingID         string   `json:"snmpv3SettingId"`
	OIDIDs                  []string `json:"oidIds,omitempty"`
	NetworkInventoryIDs     []string `json:"networkInventoryIds,omitempty"`
	LinkedPollingTemplateID string   `json:"linkedPollingTemplateId,omitempty"`
}

// SNMPv2PollingTemplate from ThothOS
type SNMPv2PollingTemplate struct {
	ID               string       `json:"_id"`
	SNMPv2TemplateID string       `json:"snmpv2TemplateId"`
	Name             string       `json:"name"`
	Description      string       `json:"description"`
	Frequency        float64      `json:"frequency"`
	Timeout          float64      `json:"timeout"`
	Retries          float64      `json:"retries"`
	PollingFrequency TimeInterval `json:"pollingFrequency"`
	DowntimeTrigger  TimeInterval `json:"downtimeTrigger"`
}

// SNMPv3PollingTemplate from ThothOS
type SNMPv3PollingTemplate struct {
	ID               string       `json:"_id"`
	SNMPv3TemplateID string       `json:"snmpv3TemplateId"`
	Name             string       `json:"name"`
	Description      string       `json:"description"`
	Frequency        float64      `json:"frequency"`
	Timeout          float64      `json:"timeout"`
	Retries          float64      `json:"retries"`
	PollingFrequency TimeInterval `json:"pollingFrequency"`
	DowntimeTrigger  TimeInterval `json:"downtimeTrigger"`
}

// GraphQLRequest is a generic GraphQL request
type GraphQLRequest struct {
	Query     string                 `json:"query"`
	Variables map[string]interface{} `json:"variables"`
}

// GraphQLResponse is a generic GraphQL response
type GraphQLResponse struct {
	Data   map[string]interface{} `json:"data,omitempty"`
	Errors []GraphQLError         `json:"errors,omitempty"`
	// Error is a refusal from before the operation ran, like one ThothOS does not know.
	Error string `json:"error,omitempty"`
}

// GraphQLError represents a GraphQL error
type GraphQLError struct {
	Message    string   `json:"message"`
	Path       []string `json:"path,omitempty"`
	Extensions struct {
		Code         string                   `json:"code,omitempty"`
		Dependencies []map[string]interface{} `json:"dependencies,omitempty"`
	} `json:"extensions,omitempty"`
}

// ProxyRegistrationInput is the input for registering a proxy
type ProxyRegistrationInput struct {
	ProxyName   string `json:"proxyName"`
	Description string `json:"description"`
	SupernetID  string `json:"supernetId"`
	SubnetID    string `json:"subnetId"`
	IPAddress   string `json:"ipAddress"`
	Port        int    `json:"port"`
	CallbackURL string `json:"callbackUrl"`
	Version     string `json:"version"`
}

// HeartbeatStatus is the status sent in heartbeat
type HeartbeatStatus struct {
	IPAddress   string `json:"ipAddress,omitempty"`
	Port        int    `json:"port,omitempty"`
	Version     string `json:"version,omitempty"`
	AgentCount  int    `json:"agentCount,omitempty"`
	DeviceCount int    `json:"deviceCount,omitempty"`
	// ConfigVersion is the version of ThothOS's settings this monitor works with.
	ConfigVersion string `json:"configVersion,omitempty"`
}

// ================================
// Monitoring results (NM -> ThothOS results-up channel)
// ================================

// MonitoringResult is one device's latest monitoring sample as reported to
// ThothOS's reportMonitoringResults mutation. It is the results-up half of the
// integration: the proxy's ICMP/SNMP pollers observe up/down + latency + loss
// on the buyer's LAN and batch them here so a down router is visible in ThothOS.
//
// Wire contract (ThothOS DeviceStatus entity, results.entity.ts):
//   - deviceName/ipAddress are REQUIRED and must be non-empty (server trims and
//     throws on empty) — the reporter never enqueues a device missing either.
//   - status MUST be "up" or "down" (any other value throws server-side, failing
//     the whole batch) — never-polled/unknown devices are excluded upstream.
//   - latencyMs/packetLossPct are optional; a nil pointer omits the field (so a
//     genuine 0 is still sent, distinct from "not measured").
//   - checkedAt is when the device was last checked, as an ISO-8601 string, never
//     when the report was sent (ThothOS#1540). It moves only with a new check.
//   - pollIntervalSeconds is how often this device is checked. ThothOS stops
//     trusting an "up" three missed checks after checkedAt, so a device checked
//     hourly needs it to not read "unknown" between checks. Older servers ignore it.
type MonitoringResult struct {
	DeviceName          string   `json:"deviceName"`
	IPAddress           string   `json:"ipAddress"`
	DeviceType          string   `json:"deviceType,omitempty"`
	Status              string   `json:"status"`
	LatencyMs           *float64 `json:"latencyMs,omitempty"`
	PacketLossPct       *float64 `json:"packetLossPct,omitempty"`
	CheckedAt           string   `json:"checkedAt,omitempty"`
	PollIntervalSeconds int      `json:"pollIntervalSeconds,omitempty"`
}

// MonitoringReportResult is ThothOS's response to reportMonitoringResults: how
// many device-status rows it upserted this call.
type MonitoringReportResult struct {
	Success  bool `json:"success"`
	Upserted int  `json:"upserted"`
}

// ================================
// Device events (NM -> ThothOS, one message per change)
// ================================

// DeviceEventsVersion is the message version this monitor speaks. The types below are
// the message as ThothOS reads it.
const DeviceEventsVersion = 1

// DeviceEventDevice says which device a message is about.
type DeviceEventDevice struct {
	ID        string `json:"id"` // the monitor's own, which outlives a rename
	Name      string `json:"name"`
	IPAddress string `json:"ipAddress"`
	Type      string `json:"type,omitempty"`
}

// DeviceEvent is one change, as reportDeviceEvents takes it.
type DeviceEvent struct {
	ID    string `json:"id"`    // sent again with the same ID, it counts once
	Order int64  `json:"order"` // only grows for one device; an older one raises nothing
	// Device is nil for a message about every device at once. DeviceCount then says
	// how many went down (or came back) together.
	Device      *DeviceEventDevice `json:"device,omitempty"`
	DeviceCount int                `json:"deviceCount,omitempty"`
	// Kind is down, up, flapping, settled, limit_crossed or limit_cleared.
	Kind string `json:"kind"`
	At   string `json:"at"`
	// PreviousState is what was told before: up, down or flapping. Empty for a
	// device ThothOS was never told about.
	PreviousState string `json:"previousState,omitempty"`
	// State is the one a settled device ended in.
	State string `json:"state,omitempty"`
	// Drops is how often the device went down since Since.
	Drops int    `json:"drops,omitempty"`
	Since string `json:"since,omitempty"`
	// Metric is latencyMs or packetLossPct, for the two limit kinds only.
	Metric string   `json:"metric,omitempty"`
	Value  *float64 `json:"value,omitempty"`
	Limit  *float64 `json:"limit,omitempty"`
}

// DeviceEventsResult is ThothOS's answer. A message named in either list is done
// with; any other is to be sent again.
type DeviceEventsResult struct {
	Success  bool     `json:"success"`
	Version  int      `json:"version"`
	Received []string `json:"received"`
	Refused  []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	} `json:"refused"`
}

// ================================
// IPAM Types from ThothOS
// ================================

// SupernetCIDR represents the supernet address and mask
type SupernetCIDR struct {
	Address string  `json:"address"`
	Mask    float64 `json:"mask"`
}

// Supernet from ThothOS IPAM
type Supernet struct {
	ID          string       `json:"_id"`
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Supernet    SupernetCIDR `json:"supernet"`
}

// SubnetCIDR represents the subnet address and mask
type SubnetCIDR struct {
	Address string  `json:"address"`
	Mask    float64 `json:"mask"`
}

// Subnet from ThothOS IPAM
type Subnet struct {
	ID          string     `json:"_id"`
	SupernetID  string     `json:"supernetId"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Subnet      SubnetCIDR `json:"subnet"`
	Gateway     string     `json:"gateway"`
}

// Pool from ThothOS IPAM
type Pool struct {
	ID          string `json:"_id"`
	SupernetID  string `json:"supernetId"`
	SubnetID    string `json:"subnetId"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	StartIP     string `json:"startIp"`
	EndIP       string `json:"endIp"`
}

// IPAddress from ThothOS IPAM
type IPAddress struct {
	ID          string `json:"_id"`
	SupernetID  string `json:"supernetId"`
	SubnetID    string `json:"subnetId"`
	PoolID      string `json:"poolId"`
	Address     string `json:"address"`
	Description string `json:"description"`
	IsUsed      bool   `json:"isUsed"`
}

// VLAN from ThothOS IPAM
type VLAN struct {
	ID          string  `json:"_id"`
	SupernetID  string  `json:"supernetId"`
	SubnetID    string  `json:"subnetId"`
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	VLANNumber  float64 `json:"vlanNumber"`
}

// IPAMConfig is the complete IPAM configuration from ThothOS
type IPAMConfig struct {
	Supernets   []Supernet  `json:"supernets"`
	Subnets     []Subnet    `json:"subnets"`
	Pools       []Pool      `json:"pools"`
	IPAddresses []IPAddress `json:"ipAddresses"`
	VLANs       []VLAN      `json:"vlans"`
}

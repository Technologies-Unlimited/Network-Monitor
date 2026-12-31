package thothos

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// thothosAcceptsCallbackURL mirrors the validation ThothOS's registerProxy
// resolver applies to callback URLs: HTTPS only, and the host must not be
// localhost, a private RFC-1918 range, or link-local. ThothOS throws when
// the URL fails that check — which would fail the entire proxy
// registration — so we pre-screen client-side and omit unacceptable URLs.
func thothosAcceptsCallbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if host == "" || host == "localhost" || host == "0.0.0.0" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return false
		}
	}
	return true
}

// Client is the ThothOS API client
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client

	// Cached data from API key validation
	companyID   string
	apiKeyID    string
	proxyID     string
	permissions []string
	expiresAt   *time.Time // nil for a key that never runs out
}

// NewClient creates a new ThothOS client
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: keepTLS,
		},
	}
}

// keepTLS follows a redirect as net/http does, but never from HTTPS to plain HTTP: the
// key, and the device logins it opens, would then cross the network in the open.
func keepTLS(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("refused a redirect from HTTPS to plain HTTP")
	}
	return nil
}

// SetProxyID says which proxy this client speaks for, when it was registered by another.
func (c *Client) SetProxyID(id string) {
	c.proxyID = id
}

// doWithRetry executes the request with bounded exponential backoff. Retries
// only on transient failures (network errors, 502/503/504); 4xx and 401/403
// are returned immediately so we don't hammer ThothOS with broken creds.
//
// Use only for idempotent calls — every Get*Templates / heartbeat /
// validate path is safe; mutating GraphQL is not retried by callers.
func (c *Client) doWithRetry(req *http.Request, body []byte) (*http.Response, error) {
	const maxAttempts = 3
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		// Re-set the body each attempt because http.Client consumes it.
		if body != nil {
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		resp, err := c.httpClient.Do(req)
		if err == nil {
			if resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
				return resp, nil
			}
			lastErr = fmt.Errorf("upstream returned %d", resp.StatusCode)
			resp.Body.Close()
		} else {
			lastErr = err
		}

		if attempt == maxAttempts {
			break
		}
		// 200ms, 500ms, 1.25s — total ≈ 2s of jitter-free backoff.
		backoff := time.Duration(1<<(attempt-1)) * 200 * time.Millisecond
		log.Debug().
			Err(lastErr).
			Int("attempt", attempt).
			Dur("backoff", backoff).
			Msg("ThothOS request failed; retrying")
		time.Sleep(backoff)
	}
	return nil, fmt.Errorf("ThothOS request failed after %d attempts: %w", maxAttempts, lastErr)
}

// ValidateAPIKey validates the API key and caches the response
func (c *Client) ValidateAPIKey() (*ApiKeyValidationResponse, error) {
	url := fmt.Sprintf("%s/api/auth/api-key/validate", c.baseURL)

	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", c.apiKey))
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.doWithRetry(req, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to validate API key: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var result ApiKeyValidationResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	if !result.Valid {
		result.Refused = resp.StatusCode == http.StatusUnauthorized
		return &result, fmt.Errorf("API key validation failed: %s", result.Error)
	}

	// Cache the response
	c.companyID = result.CompanyID
	c.apiKeyID = result.ApiKeyID
	c.proxyID = result.ProxyID
	c.permissions = result.Permissions
	c.expiresAt = nil
	if at, err := time.Parse(time.RFC3339, result.ExpiresAt); err == nil {
		c.expiresAt = &at
	}

	log.Info().
		Str("companyId", c.companyID).
		Str("apiKeyId", c.apiKeyID).
		Strs("permissions", c.permissions).
		Msg("API key validated successfully")

	return &result, nil
}

// CheckKey asks ThothOS about this client's key and leaves what the client knows alone:
// it may be at work, for a proxy that the answer need not name.
func (c *Client) CheckKey() (*ApiKeyValidationResponse, error) {
	return (&Client{baseURL: c.baseURL, apiKey: c.apiKey, httpClient: c.httpClient}).ValidateAPIKey()
}

// GetCompanyID returns the cached company ID
func (c *Client) GetCompanyID() string {
	return c.companyID
}

// GetApiKeyID returns the cached API key ID
func (c *Client) GetApiKeyID() string {
	return c.apiKeyID
}

// KeyExpiresAt returns when the validated API key runs out, nil for one that never does.
func (c *Client) KeyExpiresAt() *time.Time {
	return c.expiresAt
}

// GetProxyID returns the cached proxy ID (if set in API key)
func (c *Client) GetProxyID() string {
	return c.proxyID
}

// doGraphQL executes a read/idempotent GraphQL request WITH transient-failure
// retries. Use for queries (template/IPAM pull), heartbeat, and the idempotent
// upsert registrations — all safe to replay.
func (c *Client) doGraphQL(path string, query string, variables map[string]interface{}) (*GraphQLResponse, error) {
	return c.doGraphQLRequest(path, query, variables, true)
}

// doGraphQLOnce executes a GraphQL request WITHOUT retry — a single shot. Use
// for non-idempotent mutations (createOID) where a retry after a
// committed-but-unacknowledged first attempt would double-fire the mutation and
// create duplicates (ThothOS has no server-side uniqueness on OID to absorb it;
// see the doWithRetry doc + the OID-double-create audit finding). updateOID /
// deleteOID are idempotent but are routed here too so ALL OID mutations share
// one single-shot policy.
func (c *Client) doGraphQLOnce(path string, query string, variables map[string]interface{}) (*GraphQLResponse, error) {
	return c.doGraphQLRequest(path, query, variables, false)
}

// ErrKeyRefused means ThothOS answered that this API key is not one it accepts.
var ErrKeyRefused = errors.New("ThothOS refused the API key")

// doGraphQLRequest is the shared GraphQL executor. When retry is true it routes
// through doWithRetry (bounded exponential backoff on transient 5xx/network
// errors); when false it does exactly one request.
func (c *Client) doGraphQLRequest(path string, query string, variables map[string]interface{}, retry bool) (*GraphQLResponse, error) {
	var result GraphQLResponse
	refusal, err := c.post(path, query, variables, retry, &result)
	if err != nil {
		return nil, err
	}
	return &result, refusal.asError()
}

// graphQLRefusal is the part of an answer that says the operation did not run or failed.
type graphQLRefusal struct {
	Errors []GraphQLError `json:"errors,omitempty"`
	// Error is a refusal from before the operation ran, like one ThothOS does not know.
	Error  string `json:"error,omitempty"`
	status int
}

func (r graphQLRefusal) asError() error {
	var err error
	switch {
	case len(r.Errors) > 0:
		err = fmt.Errorf("GraphQL error: %s", r.Errors[0].Message)
	case r.Error != "":
		err = fmt.Errorf("ThothOS error: %s", r.Error)
	default:
		return nil
	}
	if r.status == http.StatusUnauthorized {
		return fmt.Errorf("%w: %w", ErrKeyRefused, err)
	}
	return err
}

// post sends one GraphQL request and reads the answer into out.
func (c *Client) post(path string, query string, variables map[string]interface{}, retry bool, out any) (graphQLRefusal, error) {
	var refusal graphQLRefusal
	url := fmt.Sprintf("%s/api/graphql/%s", c.baseURL, path)

	reqBody := GraphQLRequest{
		Query:     query,
		Variables: variables,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return refusal, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonBody))
	if err != nil {
		return refusal, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", c.apiKey))
	req.Header.Set("Content-Type", "application/json")

	var resp *http.Response
	if retry {
		resp, err = c.doWithRetry(req, jsonBody)
	} else {
		// Single shot: a mutation must never be replayed by the transport.
		resp, err = c.httpClient.Do(req)
	}
	if err != nil {
		return refusal, fmt.Errorf("failed to execute request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return refusal, fmt.Errorf("failed to read response: %w", err)
	}

	if err := json.Unmarshal(body, &refusal); err != nil {
		return refusal, fmt.Errorf("failed to parse response: %w", err)
	}
	refusal.status = resp.StatusCode
	if err := json.Unmarshal(body, out); err != nil {
		return refusal, fmt.Errorf("failed to parse response: %w", err)
	}
	return refusal, nil
}

// RegisterProxy registers or updates this proxy with ThothOS
func (c *Client) RegisterProxy(input ProxyRegistrationInput) (*ProxyConfig, error) {
	query := `mutation registerProxy($companyId: String!, $apiKeyId: String!, $input: ProxyRegistrationInput!) {
		registerProxy(companyId: $companyId, apiKeyId: $apiKeyId, input: $input) {
			_id
			companyId
			supernetId
			subnetId
			proxyName
			proxyStatus
			description
			ipAddress
			port
			callbackUrl
			version
			lastHeartbeat
			apiKeyId
			createdAt
			updatedAt
		}
	}`

	registrationInput := map[string]interface{}{
		"proxyName":   input.ProxyName,
		"description": input.Description,
		"supernetId":  input.SupernetID,
		"subnetId":    input.SubnetID,
		"ipAddress":   input.IPAddress,
		"port":        input.Port,
		"version":     input.Version,
	}
	// ThothOS's registerProxy resolver hard-rejects (throws, failing the
	// whole registration) any callbackUrl that isn't HTTPS on a public,
	// non-link-local host. The default auto-detected callback is
	// http://<LAN-IP>:<port>, which can never pass that check — so only
	// send the callback when it's acceptable, and register without push
	// webhooks otherwise (config is still pulled on startup).
	if input.CallbackURL != "" {
		if thothosAcceptsCallbackURL(input.CallbackURL) {
			registrationInput["callbackUrl"] = input.CallbackURL
		} else {
			log.Warn().
				Str("callbackUrl", input.CallbackURL).
				Msg("Callback URL is not public HTTPS; registering proxy without it (ThothOS would reject the registration outright)")
		}
	}

	variables := map[string]interface{}{
		"companyId": c.companyID,
		"apiKeyId":  c.apiKeyID,
		"input":     registrationInput,
	}

	resp, err := c.doGraphQL("network-administration/proxy", query, variables)
	if err != nil {
		return nil, err
	}

	data, ok := resp.Data["registerProxy"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected response format")
	}

	// Parse the response
	proxy := &ProxyConfig{}
	jsonData, _ := json.Marshal(data)
	if err := json.Unmarshal(jsonData, proxy); err != nil {
		return nil, fmt.Errorf("failed to parse proxy config: %w", err)
	}

	// Cache the proxy ID
	c.proxyID = proxy.ID

	log.Info().
		Str("proxyId", proxy.ID).
		Str("proxyName", proxy.ProxyName).
		Msg("Proxy registered successfully")

	return proxy, nil
}

// SendHeartbeat sends a heartbeat to ThothOS
func (c *Client) SendHeartbeat(status HeartbeatStatus) (*ProxyConfig, error) {
	if c.proxyID == "" {
		return nil, fmt.Errorf("proxy not registered, cannot send heartbeat")
	}

	query := `mutation proxyHeartbeat($proxyId: String!, $status: HeartbeatStatus!) {
		proxyHeartbeat(proxyId: $proxyId, status: $status) {
			_id
			proxyStatus
			lastHeartbeat
			agentCount
			deviceCount
			currentConfigVersion
		}
	}`

	variables := map[string]interface{}{
		"proxyId": c.proxyID,
		"status": map[string]interface{}{
			"ipAddress":     status.IPAddress,
			"port":          status.Port,
			"version":       status.Version,
			"agentCount":    status.AgentCount,
			"deviceCount":   status.DeviceCount,
			"configVersion": status.ConfigVersion,
		},
	}

	resp, err := c.doGraphQL("network-administration/proxy", query, variables)
	if err != nil {
		return nil, err
	}

	data, ok := resp.Data["proxyHeartbeat"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected response format")
	}

	proxy := &ProxyConfig{}
	jsonData, _ := json.Marshal(data)
	if err := json.Unmarshal(jsonData, proxy); err != nil {
		return nil, fmt.Errorf("failed to parse proxy config: %w", err)
	}

	return proxy, nil
}

// ReportMonitoringResults reports a batch of device monitoring results (up/down
// status + latency + packet loss) to ThothOS's reportMonitoringResults mutation
// — the NM→ThothOS results-up channel.
//
// SINGLE-SHOT by design: it routes through doGraphQLOnce (no retry wrapper). The
// caller (the session's results reporter) tolerates a failure by carrying the
// batch forward to the next tick rather than replaying at the transport layer.
//
// The `input` variable is sent as a NESTED JSON OBJECT (exactly like registerProxy
// sends its registrationInput map) — NOT a stringified JSON — so the resolver reads
// vars.input as the object. companyId is NOT sent: ThothOS injects it server-side
// from the tk_ key's tenant, so a key can only ever write its own company's rows.
func (c *Client) ReportMonitoringResults(proxyName string, results []MonitoringResult) (*MonitoringReportResult, error) {
	query := `mutation reportMonitoringResults($input: MonitoringResultsInput!) {
		reportMonitoringResults(input: $input) {
			success
			upserted
		}
	}`

	// results may be an empty (non-nil) slice; ThothOS returns {success:true,
	// upserted:0} for an empty results array. Keep it non-nil so it marshals to
	// [] rather than null.
	if results == nil {
		results = []MonitoringResult{}
	}
	input := map[string]interface{}{
		"results": results,
		// Each change is told by ReportDeviceEvents, so ThothOS raises nothing from
		// this report. An older ThothOS ignores the field and still does.
		"eventsVersion": DeviceEventsVersion,
	}
	if proxyName != "" {
		input["proxyName"] = proxyName
	}

	variables := map[string]interface{}{
		"input": input,
	}

	resp, err := c.doGraphQLOnce("network-administration/results", query, variables)
	if err != nil {
		return nil, err
	}

	data, ok := resp.Data["reportMonitoringResults"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected response format")
	}

	report := &MonitoringReportResult{}
	jsonData, _ := json.Marshal(data)
	if err := json.Unmarshal(jsonData, report); err != nil {
		return nil, fmt.Errorf("failed to parse monitoring report result: %w", err)
	}

	log.Info().
		Int("sent", len(results)).
		Int("upserted", report.Upserted).
		Bool("success", report.Success).
		Msg("Reported monitoring results to ThothOS")
	return report, nil
}

// ErrDeviceEventsUnknown means this ThothOS is from before device events. It still
// raises every change from the 30 second report.
var ErrDeviceEventsUnknown = errors.New("this ThothOS does not take device events")

// ReportDeviceEvents sends messages about changes, oldest first. Single-shot, like
// ReportMonitoringResults: the caller keeps the messages until ThothOS names them
// in its answer. companyId is not sent, for the reason given there.
func (c *Client) ReportDeviceEvents(proxyName string, events []DeviceEvent) (*DeviceEventsResult, error) {
	query := `mutation reportDeviceEvents($input: DeviceEventsInput!) {
		reportDeviceEvents(input: $input) {
			success
			version
			received
			refused { id reason }
		}
	}`

	input := map[string]interface{}{
		"version": DeviceEventsVersion,
		"events":  events,
	}
	if proxyName != "" {
		input["proxyName"] = proxyName
	}

	resp, err := c.doGraphQLOnce("network-administration/results", query, map[string]interface{}{"input": input})
	if err != nil {
		if resp != nil && strings.HasPrefix(resp.Error, "Operation reportDeviceEvents not supported") {
			return nil, ErrDeviceEventsUnknown
		}
		return nil, err
	}

	data, ok := resp.Data["reportDeviceEvents"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected response format")
	}
	result := &DeviceEventsResult{}
	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to read device events result: %w", err)
	}
	if err := json.Unmarshal(jsonData, result); err != nil {
		return nil, fmt.Errorf("failed to parse device events result: %w", err)
	}
	return result, nil
}

// OIDInput represents the input for creating/updating an OID in ThothOS
type OIDInput struct {
	OIDName        string `json:"oidName"`
	OID            string `json:"oid"`
	Description    string `json:"description"`
	ManufacturerID string `json:"manufacturerId,omitempty"`
	ModelID        string `json:"modelId,omitempty"`
	ProductID      string `json:"productId,omitempty"`
}

// CreateOID creates a new OID in ThothOS
func (c *Client) CreateOID(input OIDInput) (*OID, error) {
	query := `mutation createOID($companyId: String!, $input: OIDInput!) {
		createOID(companyId: $companyId, input: $input) {
			_id
			companyId
			oidName
			oid
			description
			manufacturerId
			modelId
			productId
		}
	}`

	variables := map[string]interface{}{
		"companyId": c.companyID,
		"input":     input,
	}

	// Single-shot: createOID is NOT idempotent (no server-side uniqueness),
	// so it must never be replayed by the retry transport.
	resp, err := c.doGraphQLOnce("network-administration/snmp", query, variables)
	if err != nil {
		return nil, err
	}

	data, ok := resp.Data["createOID"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected response format")
	}

	jsonData, _ := json.Marshal(data)
	var oid OID
	if err := json.Unmarshal(jsonData, &oid); err != nil {
		return nil, fmt.Errorf("failed to parse OID response: %w", err)
	}

	log.Info().Str("oid", oid.OID).Str("name", oid.OIDName).Msg("Created OID in ThothOS")
	return &oid, nil
}

// UpdateOID updates an existing OID in ThothOS
func (c *Client) UpdateOID(id string, input OIDInput) (*OID, error) {
	query := `mutation updateOID($companyId: String!, $_id: String!, $input: OIDInput!) {
		updateOID(companyId: $companyId, _id: $_id, input: $input) {
			_id
			companyId
			oidName
			oid
			description
			manufacturerId
			modelId
			productId
		}
	}`

	variables := map[string]interface{}{
		"companyId": c.companyID,
		"_id":       id,
		"input":     input,
	}

	// Single-shot: OID mutations share one no-retry policy (see doGraphQLOnce).
	resp, err := c.doGraphQLOnce("network-administration/snmp", query, variables)
	if err != nil {
		return nil, err
	}

	data, ok := resp.Data["updateOID"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected response format")
	}

	jsonData, _ := json.Marshal(data)
	var oid OID
	if err := json.Unmarshal(jsonData, &oid); err != nil {
		return nil, fmt.Errorf("failed to parse OID response: %w", err)
	}

	log.Info().Str("id", id).Str("name", oid.OIDName).Msg("Updated OID in ThothOS")
	return &oid, nil
}

// DeleteOID deletes an OID from ThothOS
func (c *Client) DeleteOID(id string) (bool, error) {
	query := `mutation deleteOID($companyId: String!, $_id: String!) {
		deleteOID(companyId: $companyId, _id: $_id)
	}`

	variables := map[string]interface{}{
		"companyId": c.companyID,
		"_id":       id,
	}

	// Single-shot: OID mutations share one no-retry policy (see doGraphQLOnce).
	resp, err := c.doGraphQLOnce("network-administration/snmp", query, variables)
	if err != nil {
		return false, err
	}

	deleted, ok := resp.Data["deleteOID"].(bool)
	if !ok {
		return false, fmt.Errorf("unexpected response format")
	}

	log.Info().Str("id", id).Bool("deleted", deleted).Msg("Deleted OID from ThothOS")
	return deleted, nil
}

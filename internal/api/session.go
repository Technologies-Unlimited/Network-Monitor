package api

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Technologies-Unlimited/Network-Proxy/internal/middleware"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/models"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/netutil"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/safego"
	"github.com/Technologies-Unlimited/Network-Proxy/internal/thothos"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// defaultHeartbeatInterval is how often a live session reports liveness to
// ThothOS. It is a package var (not a const) purely so tests can shrink it to
// exercise the loop deterministically; production never overrides it.
var defaultHeartbeatInterval = 60 * time.Second

// ThothOSSessionConfig carries everything the session lifecycle needs to
// register the proxy and then run the heartbeat + config-pull loop. It is the
// single input to StartThothOSSession, which is called identically from the
// three entry points that can bring the proxy online: the boot path, the
// MFA-login flow, and the settings-connect flow. Before this existed, only the
// boot path ever started the heartbeat, so a proxy brought up via the wizard
// (login or settings) showed "online" with frozen counts until a restart.
type ThothOSSessionConfig struct {
	Client      *thothos.Client
	DB          *gorm.DB
	ProxyName   string
	Description string
	IPAddress   string
	Port        int
	Version     string

	// HeartbeatInterval overrides defaultHeartbeatInterval when > 0. Only tests
	// set this; the entry points leave it zero.
	HeartbeatInterval time.Duration
}

// thothosSession owns the single cancelable context under which the live
// heartbeat + config-pull loop runs. Every entry point routes through the one
// package-level instance (sessionManager) so there is ever only ONE liveness
// loop, and disconnect/logout can cancel it. A generation counter guarantees a
// superseded loop's cleanup can never clobber the state of a newer loop.
type thothosSession struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	gen    uint64
	active bool
}

var sessionManager = &thothosSession{}

// start cancels any prior loop and runs action under a fresh cancelable
// context in its own goroutine. Non-blocking: the caller does not wait for a
// prior loop to drain (a heartbeat is idempotent, so a brief overlap is
// harmless).
func (s *thothosSession) start(action func(ctx context.Context)) {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel = cancel
	s.done = done
	s.gen++
	myGen := s.gen
	s.active = true
	s.mu.Unlock()

	safego.Go("thothos-session", func() {
		defer func() {
			s.mu.Lock()
			// Only clear state if we are still the current generation; a
			// newer start()/stop() bumped gen and owns the state now.
			if s.gen == myGen {
				s.active = false
				s.cancel = nil
			}
			s.mu.Unlock()
			close(done)
		}()
		action(ctx)
	})
}

// waitStopped blocks until the currently-tracked loop goroutine has fully
// exited (including any in-flight heartbeat) or timeout elapses. Used for
// deterministic teardown in tests and could back a future graceful-shutdown
// wait; production StopThothOSSession stays non-blocking.
func (s *thothosSession) waitStopped(timeout time.Duration) {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// stop cancels the running loop (if any) and marks the session inactive
// immediately. Safe to call when nothing is running.
func (s *thothosSession) stop() {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.active = false
	s.gen++
	s.mu.Unlock()
}

func (s *thothosSession) isActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// StartThothOSSession registers (or re-registers) the proxy with ThothOS and,
// on success, launches the initial config pull and the heartbeat loop under a
// single cancelable context owned by the session manager. Any previously
// running session is cancelled first, so exactly one heartbeat loop is ever
// live. It returns the registered proxy config so the caller can log/inspect
// the proxy ID. On registration failure it returns the error and starts nothing.
func StartThothOSSession(cfg ThothOSSessionConfig) (*thothos.ProxyConfig, error) {
	proxyConfig, err := cfg.Client.RegisterProxy(thothos.ProxyRegistrationInput{
		ProxyName:   cfg.ProxyName,
		Description: cfg.Description,
		SupernetID:  "default",
		SubnetID:    "default",
		IPAddress:   cfg.IPAddress,
		Port:        cfg.Port,
		// No callback URL: the webhook push channel is removed; config reaches
		// the proxy via the pull-apply loop instead.
		CallbackURL: "",
		Version:     cfg.Version,
	})
	if err != nil {
		return nil, err
	}

	// Publish the proxy ID everywhere liveness needs it: the in-memory auth
	// context (used by the heartbeat client) and, when an install persists a
	// ProxyConfig row (the MFA-login flow), the row itself.
	middleware.UpdateProxyID(proxyConfig.ID)
	persistProxyRegistration(cfg.DB, proxyConfig.ID)

	interval := cfg.HeartbeatInterval
	if interval <= 0 {
		interval = defaultHeartbeatInterval
	}

	sessionManager.start(func(ctx context.Context) {
		// The settings are asked for at once, and again whenever a heartbeat says that they
		// changed (ThothOS#8558). In between the monitor works from its own copy.
		changed := make(chan struct{}, 1)
		safego.Go("thothos-config", func() {
			runConfigLoop(ctx, cfg, changed)
		})
		// Report poller results (device up/down + latency + loss) UP to ThothOS
		// on a fixed cadence. This is the results-up channel — without it a down
		// router on the buyer's LAN is invisible in ThothOS; the only NM->ThothOS
		// data was the 5-scalar heartbeat.
		startResultsReporter(ctx, cfg)
		// Tell ThothOS of each change that lasted, in one message (device_events.go).
		startDeviceEventSender(ctx, cfg)
		runHeartbeatLoop(ctx, cfg, interval, changed)
	})

	return proxyConfig, nil
}

// bootRetryMin/bootRetryMax bound the pause between two tries to connect with the
// saved credentials after a start that could not reach ThothOS. Package vars only so
// tests can shrink them.
var (
	bootRetryMin = 10 * time.Second
	bootRetryMax = 5 * time.Minute
)

// ConnectOnBoot connects with the saved credentials. When that fails the monitor runs
// standalone and keeps trying: after a power cut it is often up before the internet
// is, and before this it then reported nothing until someone restarted it.
func ConnectOnBoot(cfg ThothOSSessionConfig) {
	err := connectSaved(cfg, func() bool { return true })
	if err == nil {
		return
	}
	if errors.Is(err, errKeySwitchedOff) {
		middleware.SetStandaloneMode(true)
		return
	}
	log.Error().Err(err).Msg("Failed to connect to ThothOS - trying again until it can be reached")
	if middleware.GetGlobalAuthContext() == nil {
		middleware.SetStandaloneMode(true)
	}
	// Not once connected through the login or the settings meanwhile, or disconnected for
	// good: a disconnect deletes the saved credentials.
	wanted := func() bool { return !ThothOSSessionActive() && installedThothOSOrigin(cfg.DB) != "" }
	safego.Go("thothos-boot-retry", func() {
		for pause := bootRetryMin; ; pause = min(pause*2, bootRetryMax) {
			time.Sleep(pause)
			if !wanted() {
				return
			}
			err := connectSaved(cfg, wanted)
			if errors.Is(err, errKeySwitchedOff) {
				return
			}
			if err != nil {
				log.Warn().Err(err).Msg("Still no connection to ThothOS")
				continue
			}
			return
		}
	})
}

// errKeySwitchedOff ends the tries to connect with a key.
var errKeySwitchedOff = errors.New("ThothOS switched this key off")

// connectSaved validates the key and starts the session. The validation can wait a
// minute for an answer, so it asks once more whether the session is still wanted.
func connectSaved(cfg ThothOSSessionConfig, wanted func() bool) error {
	auth, err := cfg.Client.ValidateAPIKey()
	if err != nil {
		if auth != nil && auth.Refused && wanted() && keySwitchedOff(cfg.DB) {
			endSwitchedOffKey(cfg.DB)
			return errKeySwitchedOff
		}
		return err
	}
	if !wanted() {
		return nil
	}
	middleware.SetGlobalAuthContext(&middleware.AuthContext{
		CompanyID:   auth.CompanyID,
		APIKeyID:    auth.ApiKeyID,
		ProxyID:     auth.ProxyID,
		Permissions: auth.Permissions,
	})
	proxyConfig, err := StartThothOSSession(cfg)
	if err != nil {
		return fmt.Errorf("failed to register proxy with ThothOS: %w", err)
	}
	middleware.SetStandaloneMode(false)
	log.Info().
		Str("companyId", auth.CompanyID).
		Str("proxyId", proxyConfig.ID).
		Str("proxyName", proxyConfig.ProxyName).
		Msg("Proxy registered with ThothOS")
	return nil
}

// runConfigLoop asks for the settings at the start and then each time changed says that
// ThothOS has others, until ctx is cancelled. A pull that fails is tried again after the
// next heartbeat, which still finds the version different.
func runConfigLoop(ctx context.Context, cfg ThothOSSessionConfig, changed <-chan struct{}) {
	for {
		res, err := syncConfig(cfg.DB, cfg.Client)
		switch {
		case err == nil:
			logApplyResult(res)
		case errors.Is(err, thothos.ErrKeyRefused):
			checkRefusedKey(cfg)
		default:
			log.Warn().Err(err).Msg("The settings could not be taken from ThothOS; going on with the ones stored here")
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

// checkRefusedKey asks ThothOS once more about a key it refused, and has a key that was
// switched off end the connection and take the device logins with it.
func checkRefusedKey(cfg ThothOSSessionConfig) {
	keyID := cfg.Client.GetApiKeyID()
	answer, err := cfg.Client.ValidateAPIKey()
	if err == nil || answer == nil || !answer.Refused {
		return // an outage, or it was only for a moment
	}
	// A new sign-in switches the old key off: what it says is no longer about this monitor.
	if auth := middleware.GetGlobalAuthContext(); auth == nil || auth.APIKeyID != keyID {
		return
	}
	if !keySwitchedOff(cfg.DB) {
		log.Warn().Msg("This monitor's ThothOS key ran out; sign in again. It goes on with the settings stored here")
		return
	}
	StopThothOSSession()
	middleware.SetGlobalAuthContext(nil)
	middleware.SetStandaloneMode(true)
	endSwitchedOffKey(cfg.DB)
}

// keySwitchedOff reports whether a key that ThothOS itself refused was switched off, and
// did not simply run out (ThothOS#7262). An hour is left for a clock that is off.
func keySwitchedOff(db *gorm.DB) bool {
	stored, err := loadThothOSCopy(db)
	if err != nil || stored == nil {
		return false // nothing here to take away
	}
	return stored.KeyExpiresAt == nil || time.Now().Before(stored.KeyExpiresAt.Add(-time.Hour))
}

func endSwitchedOffKey(db *gorm.DB) {
	log.Error().Msg("ThothOS switched this monitor's key off: it no longer asks, and deletes the device logins it had from ThothOS")
	if err := forgetLogins(db); err != nil {
		log.Error().Err(err).Msg("The device logins could not be deleted")
	}
}

// StopThothOSSession cancels the live heartbeat + config-pull loop. Used by the
// disconnect/logout teardown and by graceful shutdown. Safe to call when no
// session is running.
func StopThothOSSession() {
	sessionManager.stop()
}

// ThothOSSessionActive reports whether a heartbeat loop is currently running.
func ThothOSSessionActive() bool {
	return sessionManager.isActive()
}

// persistProxyRegistration records the registered proxy ID and validation time
// on the persisted ProxyConfig row when one exists (the MFA-login flow). The
// settings-connect flow persists to the Settings table instead and has no
// ProxyConfig row, so this is a no-op there.
func persistProxyRegistration(db *gorm.DB, proxyID string) {
	if db == nil {
		return
	}
	var config models.ProxyConfig
	if err := db.First(&config).Error; err != nil {
		return
	}
	if err := db.Model(&config).Updates(map[string]interface{}{
		"proxy_id":       proxyID,
		"last_validated": time.Now(),
	}).Error; err != nil {
		log.Error().Err(err).Msg("Failed to persist proxy registration")
	}
}

// runHeartbeatLoop sends a heartbeat every interval until ctx is cancelled.
// This is the ONE liveness loop; cancelling ctx (disconnect/logout/shutdown)
// stops it cleanly.
func runHeartbeatLoop(ctx context.Context, cfg ThothOSSessionConfig, interval time.Duration, configChanged chan<- struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	log.Info().Dur("interval", interval).Msg("ThothOS heartbeat loop started")

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("ThothOS heartbeat loop stopped")
			return
		case <-ticker.C:
			if sendHeartbeat(cfg) {
				select {
				case configChanged <- struct{}{}:
				default: // one is already waiting
				}
			}
		}
	}
}

// sendHeartbeat reports current node/device counts to ThothOS and, on success,
// stamps the local ProxyConfig.LastHeartbeat so the proxy's own /auth/status
// view is not permanently stale. It returns whether ThothOS has other settings for this
// monitor than the ones it works with.
func sendHeartbeat(cfg ThothOSSessionConfig) (configChanged bool) {
	var nodeCount int64
	var deviceCount int64

	if err := cfg.DB.Model(&models.Node{}).Count(&nodeCount).Error; err != nil {
		log.Error().Err(err).Msg("Failed to count nodes for heartbeat")
	}
	if err := cfg.DB.Model(&models.Device{}).Count(&deviceCount).Error; err != nil {
		log.Error().Err(err).Msg("Failed to count devices for heartbeat")
	}

	held := heldConfigVersion(cfg.DB, cfg.Client.GetCompanyID())
	answer, err := cfg.Client.SendHeartbeat(thothos.HeartbeatStatus{
		IPAddress:     netutil.OutboundIP(),
		Port:          cfg.Port,
		Version:       cfg.Version,
		AgentCount:    int(nodeCount),
		DeviceCount:   int(deviceCount),
		ConfigVersion: held,
	})
	if errors.Is(err, thothos.ErrKeyRefused) {
		checkRefusedKey(cfg)
		return false
	}
	if err != nil {
		log.Warn().Err(err).Msg("Failed to send heartbeat to ThothOS")
		return false
	}

	stampLastHeartbeat(cfg.DB)
	log.Debug().
		Int64("nodes", nodeCount).
		Int64("devices", deviceCount).
		Msg("Heartbeat sent to ThothOS")

	// An older ThothOS says nothing about its settings.
	if answer.CurrentConfigVersion == "" {
		return false
	}
	if answer.CurrentConfigVersion != held {
		return true
	}
	if err := cfg.DB.Model(&models.ThothOSCopy{}).Where("version = ?", held).Update("confirmed_at", time.Now()).Error; err != nil {
		log.Debug().Err(err).Msg("Failed to stamp that the settings are still current")
	}
	return false
}

// stampLastHeartbeat best-effort records the heartbeat time on the persisted
// ProxyConfig row (MFA-login installs). No-op when no row exists.
func stampLastHeartbeat(db *gorm.DB) {
	if db == nil {
		return
	}
	var config models.ProxyConfig
	if err := db.First(&config).Error; err != nil {
		return
	}
	now := time.Now()
	if err := db.Model(&config).Update("last_heartbeat", now).Error; err != nil {
		log.Debug().Err(err).Msg("Failed to stamp last heartbeat on ProxyConfig")
	}
}

// teardownThothOSSession stops the live session and removes every persisted
// fallback a restart could use to silently reconnect, then flips the process
// into standalone mode. Shared by the settings "disconnect" and the login
// "logout" paths so both are coherent: no cosmetic-only disconnect, no
// heartbeat surviving a disconnect, no restart auto-reconnect, and — because
// standalone bypasses RequireAuth — the login and settings-reconnect endpoints
// stay reachable after logout instead of 401-bricking.
//
// It returns a non-nil error if EITHER persisted fallback failed to delete. The
// live session is still stopped and the process still flips to standalone (so
// the box stays usable), but a returned error means saved credentials may have
// SURVIVED on disk and could auto-reconnect on the next boot — the caller MUST
// surface that instead of reporting a clean "standalone mode".
func teardownThothOSSession(db *gorm.DB) error {
	// 1. Stop the heartbeat + config-pull loop.
	StopThothOSSession()

	// 2. Drop the in-memory auth state.
	middleware.SetGlobalAuthContext(nil)

	// 3. Delete BOTH persisted fallbacks. main.go's boot reads the Settings
	//    config (GetThothOSConfig) first and falls back to the ProxyConfig row
	//    (LoadConfigOnStartup); either surviving would auto-reconnect on the
	//    next boot, which is exactly the cosmetic-disconnect bug. Collect (not
	//    swallow) each error so a failed delete can be surfaced to the operator.
	//    The device logins the company gave this monitor go with them.
	var errs []error
	if err := forgetLogins(db); err != nil {
		log.Error().Err(err).Msg("Failed to delete the device logins from ThothOS on teardown")
		errs = append(errs, err)
	}
	if err := models.ClearThothOSConfig(db); err != nil {
		log.Error().Err(err).Msg("Failed to clear ThothOS settings on teardown")
		errs = append(errs, err)
	}
	if err := db.Unscoped().Where("id > ?", 0).Delete(&models.ProxyConfig{}).Error; err != nil {
		log.Error().Err(err).Msg("Failed to clear ProxyConfig on teardown")
		errs = append(errs, fmt.Errorf("clearing ProxyConfig: %w", err))
	}

	// 4. Flip to standalone so the box stays usable and reconnect/login remain
	//    reachable, even if a persisted row could not be removed.
	middleware.SetStandaloneMode(true)

	return errors.Join(errs...)
}

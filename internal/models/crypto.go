package models

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
)

// fieldCrypto provides symmetric encryption for sensitive GORM fields (API
// keys, SNMP credentials, webhook secrets). The first key seals; every key opens,
// so a value sealed before NETWORK_MONITOR_SECRET_KEY was set can still be read.
//
// Ciphertext format: base64( "v1:" || nonce || ciphertext+tag )
// The "v1:" envelope prefix lets BeforeSave/AfterFind hooks distinguish
// already-encrypted values (e.g. when a row is loaded, mutated, and re-saved)
// from plaintext that still needs encryption.
type fieldCryptoState struct {
	keys   []cipher.AEAD
	ready  bool
	keyErr error
}

var (
	fieldCrypto   fieldCryptoState
	fieldCryptoMu sync.Mutex
)

const encEnvelopePrefix = "v1:"

// NETWORK_MONITOR_SECRET_KEY_ENV is the env var name that supplies the
// at-rest encryption key. The value is any non-empty string; it is hashed
// through SHA-256 to produce a 32-byte AES-256 key, so operators can paste
// a long passphrase or a hex secret interchangeably.
const NETWORK_MONITOR_SECRET_KEY_ENV = "NETWORK_MONITOR_SECRET_KEY"

// PrepareFieldKey makes sure that there is a key to seal secrets with, before the
// database is used: NETWORK_MONITOR_SECRET_KEY, or else a random one in a file beside
// the database that only this service can read, made on the first start.
func PrepareFieldKey(dbPath string) error {
	path := dbPath + ".key"
	secrets := []string{}
	if raw := os.Getenv(NETWORK_MONITOR_SECRET_KEY_ENV); raw != "" {
		secrets = append(secrets, raw)
	}
	stored, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read the key for stored secrets: %w", err)
	}
	if len(stored) == 0 && len(secrets) == 0 {
		if stored, err = createKeyFile(path); err != nil {
			return fmt.Errorf("make a key for stored secrets: %w", err)
		}
		log.Info().Str("file", path).Msg("Made a key for the secrets in the database; back it up with the database")
	}
	if len(stored) > 0 {
		secrets = append(secrets, string(stored))
	}

	keys := make([]cipher.AEAD, len(secrets))
	for i, secret := range secrets {
		if keys[i], err = fieldKey(secret); err != nil {
			return err
		}
	}
	fieldCryptoMu.Lock()
	defer fieldCryptoMu.Unlock()
	fieldCrypto = fieldCryptoState{keys: keys, ready: true}
	return nil
}

func createKeyFile(path string) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	key := []byte(base64.StdEncoding.EncodeToString(random))
	// Whole or not at all: a half written key would lock out what it sealed.
	half := path + ".new"
	if err := os.Remove(half); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := createPrivateFile(half)
	if err != nil {
		return nil, err
	}
	_, err = file.Write(key)
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		return nil, err
	}
	return key, os.Rename(half, path)
}

func fieldKey(secret string) (cipher.AEAD, error) {
	sum := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return gcm, nil
}

// loadFieldCrypto returns the keys, the one that seals first. Without
// PrepareFieldKey (tests) that is NETWORK_MONITOR_SECRET_KEY, or none, which
// callers treat as plaintext.
func loadFieldCrypto() ([]cipher.AEAD, error) {
	fieldCryptoMu.Lock()
	defer fieldCryptoMu.Unlock()

	if fieldCrypto.ready {
		return fieldCrypto.keys, fieldCrypto.keyErr
	}
	fieldCrypto.ready = true

	raw := os.Getenv(NETWORK_MONITOR_SECRET_KEY_ENV)
	if raw == "" {
		return nil, nil
	}
	key, err := fieldKey(raw)
	if err != nil {
		fieldCrypto.keyErr = err
		return nil, err
	}
	fieldCrypto.keys = []cipher.AEAD{key}
	return fieldCrypto.keys, nil
}

// EncryptField encrypts s with the process-wide field key. If no key is
// configured, returns s unchanged so the database still stores something
// readable — marked with no envelope prefix so DecryptField returns it as
// plaintext. The server always has one (PrepareFieldKey).
func EncryptField(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if _, sealed := envelope(s); sealed {
		// Idempotent: value was loaded encrypted and re-saved without the
		// plaintext ever being touched by code (GORM does that on Save()).
		return s, nil
	}
	keys, err := loadFieldCrypto()
	if err != nil {
		return "", err
	}
	if len(keys) == 0 {
		return s, nil
	}
	nonce := make([]byte, keys[0].NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	ct := keys[0].Seal(nil, nonce, []byte(s), nil)
	payload := append(nonce, ct...)
	return encEnvelopePrefix + base64.StdEncoding.EncodeToString(payload), nil
}

// DecryptField is the inverse of EncryptField. Values missing the envelope
// prefix are returned as-is (legacy plaintext rows from before encryption
// was enabled).
//
// Fail-soft policy: if a row is encrypted but the key is missing or the
// ciphertext is corrupt, this returns the raw ciphertext-string and a nil
// error after logging once at Warn. The previous "return error" behaviour
// failed AfterFind on every read, so a single missing env var would brick
// the whole dashboard. Returning the envelope string keeps the row
// loadable; the caller will see a non-empty but unusable secret and the
// operator gets a loud log line instead of a blank UI.
func DecryptField(s string) (string, error) {
	payload, sealed := envelope(s)
	if !sealed {
		return s, nil
	}
	keys, err := loadFieldCrypto()
	if err != nil {
		warnDecryptFailureOnce("crypto load failed; secret unreadable", err)
		return s, nil
	}
	plain, _, ok := openEnvelope(keys, payload)
	if !ok {
		warnDecryptFailureOnce("none of this monitor's keys opens a stored secret", nil)
		return s, nil
	}
	return plain, nil
}

// ResealField brings one stored value up to date: sealed, with the key that seals
// now. readable is false for a value that none of the keys opens.
func ResealField(stored string) (sealed string, readable bool, err error) {
	payload, isSealed := envelope(stored)
	if !isSealed {
		sealed, err = EncryptField(stored)
		return sealed, true, err
	}
	keys, err := loadFieldCrypto()
	if err != nil {
		return stored, false, err
	}
	plain, key, ok := openEnvelope(keys, payload)
	if !ok || key == 0 {
		return stored, ok, nil
	}
	sealed, err = EncryptField(plain)
	return sealed, true, err
}

// openEnvelope returns the plain value and which of the keys opened it.
func openEnvelope(keys []cipher.AEAD, payload []byte) (plain string, key int, ok bool) {
	for i, aead := range keys {
		nonce, ct := payload[:aead.NonceSize()], payload[aead.NonceSize():]
		if opened, err := aead.Open(nil, nonce, ct, nil); err == nil {
			return string(opened), i, true
		}
	}
	return "", 0, false
}

// decryptWarnOnce ensures the operator-facing warning fires once per
// process lifetime even though DecryptField may be called thousands of
// times per second.
var decryptWarnOnce sync.Once

func warnDecryptFailureOnce(msg string, err error) {
	decryptWarnOnce.Do(func() {
		ev := log.Warn().Str("subsystem", "field-crypto")
		if err != nil {
			ev = ev.Err(err)
		}
		ev.Msg(msg + " — secrets will appear empty/garbled until resolved")
	})
}

// envelope returns what a sealed value holds. A login that only happens to start with
// "v1:" is not one: it is sealed like any other.
func envelope(s string) (payload []byte, sealed bool) {
	encoded, ok := strings.CutPrefix(s, encEnvelopePrefix)
	if !ok {
		return nil, false
	}
	const nonceAndTag = 12 + 16 // AES-GCM's standard sizes
	payload, err := base64.StdEncoding.DecodeString(encoded)
	return payload, err == nil && len(payload) > nonceAndTag
}

// CryptoKeyConfigured reports whether a field-encryption key is set. main.go
// logs a one-time warning at startup if this returns false so operators
// aren't surprised by plaintext secrets on disk.
func CryptoKeyConfigured() bool {
	keys, _ := loadFieldCrypto()
	return len(keys) > 0
}

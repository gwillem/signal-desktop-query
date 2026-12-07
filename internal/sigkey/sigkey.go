// Package sigkey recovers the SQLCipher key of a Signal Desktop database.
//
// Signal Desktop (>= 7.17) stores the database key in config.json as
// "encryptedKey", wrapped with Electron safeStorage (Chromium OSCrypt):
//
//	macOS: "v10" + AES-128-CBC(PBKDF2-SHA1(keychainPw, "saltysalt", 1003), iv = 16 spaces)
//	Linux: "v11" (keyring) or "v10" (no keyring, password "peanuts"), 1 iteration
//
// The keychain password is the "Signal Safe Storage" item (macOS) or the
// libsecret / KWallet entry (Linux). Windows (DPAPI + AES-GCM) is not done here.
package sigkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// PBKDF2 with HMAC-SHA1 (stdlib only, so there are no extra dependencies).
func PBKDF2SHA1(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha1.New, password)
	var out []byte
	for block := uint32(1); len(out) < keyLen; block++ {
		prf.Reset()
		prf.Write(salt)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], block)
		prf.Write(b[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func Decrypt(password, encryptedHex, prefix string, iter int) (string, error) {
	raw, err := hex.DecodeString(encryptedHex)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(string(raw), prefix) {
		return "", fmt.Errorf("encryptedKey starts with %q, expected %q", raw[:3], prefix)
	}
	ct := raw[len(prefix):]
	if len(ct) == 0 || len(ct)%16 != 0 {
		return "", errors.New("bad ciphertext length")
	}
	blk, _ := aes.NewCipher(PBKDF2SHA1([]byte(password), []byte("saltysalt"), iter, 16))
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, []byte(strings.Repeat(" ", 16))).CryptBlocks(pt, ct)
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > 16 {
		return "", errors.New("wrong password (bad padding)")
	}
	return string(pt[:len(pt)-pad]), nil
}

// Get returns the hex database key. password overrides the keychain lookup.
func Get(dataDir, password string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "config.json"))
	if err != nil {
		return "", err
	}
	var cfg struct {
		Key                string `json:"key"`
		EncryptedKey       string `json:"encryptedKey"`
		SafeStorageBackend string `json:"safeStorageBackend"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", err
	}
	if cfg.Key != "" {
		return cfg.Key, nil
	}
	if cfg.EncryptedKey == "" {
		return "", errors.New("no key in config.json")
	}
	switch runtime.GOOS {
	case "darwin":
		if password == "" {
			out, err := exec.Command("security", "find-generic-password", "-ws", "Signal Safe Storage").Output()
			if err != nil {
				return "", fmt.Errorf("keychain lookup failed: %w", err)
			}
			password = strings.TrimSpace(string(out))
		}
		return Decrypt(password, cfg.EncryptedKey, "v10", 1003)
	case "linux":
		if password != "" {
			// Explicit password: tests pass macOS-style keys here too.
			if k, err := Decrypt(password, cfg.EncryptedKey, "v10", 1003); err == nil {
				return k, nil
			}
			if k, err := Decrypt(password, cfg.EncryptedKey, "v11", 1); err == nil {
				return k, nil
			}
			return "", errors.New("could not decrypt the database key: wrong password?")
		}
		raw, _ := hex.DecodeString(cfg.EncryptedKey)
		if strings.HasPrefix(string(raw), "v10") {
			return Decrypt("peanuts", cfg.EncryptedKey, "v10", 1)
		}
		out, err := exec.Command("secret-tool", "lookup", "application", "Signal").Output()
		if err != nil {
			return "", fmt.Errorf("secret-tool lookup failed: %w", err)
		}
		return Decrypt(strings.TrimSpace(string(out)), cfg.EncryptedKey, "v11", 1)
	}
	return "", fmt.Errorf("%s not supported yet", runtime.GOOS)
}

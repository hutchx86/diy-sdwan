// Package wgkeys generates WireGuard-compatible X25519 keypairs.
package wgkeys

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// KeyPair is a WireGuard-compatible X25519 keypair.
type KeyPair struct {
	Private [32]byte
	Public  [32]byte
}

// Generate creates a new random keypair, clamped per the WireGuard/X25519
// convention (same clamping `wg genkey` applies).
func Generate() (KeyPair, error) {
	var kp KeyPair
	if _, err := rand.Read(kp.Private[:]); err != nil {
		return KeyPair{}, fmt.Errorf("wgkeys: reading random bytes: %w", err)
	}
	kp.Private[0] &= 248
	kp.Private[31] &= 127
	kp.Private[31] |= 64

	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, fmt.Errorf("wgkeys: deriving public key: %w", err)
	}
	copy(kp.Public[:], pub)
	return kp, nil
}

// PrivateBase64 returns the private key in the base64 form WireGuard
// config files and the Network app UI expect.
func (k KeyPair) PrivateBase64() string {
	return base64.StdEncoding.EncodeToString(k.Private[:])
}

// PublicBase64 returns the public key in the base64 form WireGuard
// config files and the Network app UI expect.
func (k KeyPair) PublicBase64() string {
	return base64.StdEncoding.EncodeToString(k.Public[:])
}

// PublicFromPrivate derives the WireGuard public key from a base64 private
// key. It lets validation catch a bundle that paired keys from two hosts.
func PublicFromPrivate(private string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(private)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("wgkeys: private key must be 32 base64 bytes")
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("wgkeys: deriving public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

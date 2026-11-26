package main

// signer.go - minisign raw signatures for the listener stub.
//
// A real listener never hands out an unsigned poll body: server/cryptography's
// CipherContext.Encrypt prepends the server's 74 byte minisign raw signature to
// the ciphertext, and the Go implant refuses anything it cannot verify
// (implant/sliver/cryptography CipherContext.Decrypt). The stub therefore signs
// exactly like the server does, so the C port has to verify for real.
//
// The key pair is derived from the age identity the stub already needs, the same
// way tests/mtls-testserver derives its envelope signing key, which keeps the
// fixture self-contained (no key files to check in):
//
//   seed  = SHA256("env-signing-v1:" + age identity)
//   keyid = LE64(BLAKE2b-256(public key)[:8])
//   sig   = [0x45 0x64][keyid u64 LE][ed25519(message) 64]
//
// STUB_SIGNER_PUB makes the stub write the two line minisign public key file the
// harness then injects as minisign_server_public_key. STUB_SIGN=0 makes it send an
// unsigned (zero) header instead, which is how the offline regression proves the
// implant rejects it.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"golang.org/x/crypto/blake2b"
)

const stubSigningSeedPrefix = "env-signing-v1:"
const stubRawSigLen = 74

type stubSigner struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID uint64
	sign  bool
}

func newStubSigner(ageIdentity string, sign bool) *stubSigner {
	seed := sha256.Sum256([]byte(stubSigningSeedPrefix + ageIdentity))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	digest := blake2b.Sum256(pub)
	return &stubSigner{
		priv:  priv,
		pub:   pub,
		keyID: binary.LittleEndian.Uint64(digest[:8]),
		sign:  sign,
	}
}

// publicKeyText renders the two line minisign public key file the implant parses.
func (s *stubSigner) publicKeyText() string {
	raw := make([]byte, 42)
	raw[0], raw[1] = 0x45, 0x64 // 0x6445 little endian: EdDSA
	binary.LittleEndian.PutUint64(raw[2:], s.keyID)
	copy(raw[10:], s.pub)
	return fmt.Sprintf("untrusted comment: minisign public key: %016X\n%s\n",
		s.keyID, base64.StdEncoding.EncodeToString(raw))
}

// rawSignature builds the 74 byte minisign header for msg.
func (s *stubSigner) rawSignature(msg []byte) []byte {
	sig := make([]byte, stubRawSigLen)
	binary.LittleEndian.PutUint16(sig, 0x6445)
	binary.LittleEndian.PutUint64(sig[2:], s.keyID)
	copy(sig[10:], ed25519.Sign(s.priv, msg))
	return sig
}

// seal prefixes the ciphertext with the signature the implant is expected to
// verify. With signing disabled it emits the same length of zeros, i.e. a body
// that carries no valid signature at all.
func (s *stubSigner) seal(ciphertext []byte) []byte {
	var header []byte
	if s.sign {
		header = s.rawSignature(ciphertext)
	} else {
		header = make([]byte, stubRawSigLen)
	}
	return append(header, ciphertext...)
}

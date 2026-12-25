// WireGuard Noise responder stub for stage C part 1 (wg_device: UDP handshake + transport).
// Uses Go's x/crypto packages and the same handshake math as
// vendor/golang.zx2c4.com/wireguard/device/noise-protocol.go. Responds to a handshake
// initiation, then echoes every transport packet back to the initiator (encrypted with its
// own send key and counter).
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"hash"
	"net"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	NoiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	WGIdentifier      = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	WGLabelMAC1       = "mac1----"
	WGLabelCookie     = "cookie--"
)

// macKeyed128 is a keyed BLAKE2s-128 (mac1/mac2).
func macKeyed128(key []byte, msg []byte) [16]byte {
	m, _ := blake2s.New128(key)
	m.Write(msg)
	var out [16]byte
	copy(out[:], m.Sum(nil))
	return out
}

// makeCookieReply builds a 64-byte cookie reply (type 3) for an initiation: the cookie is
// encrypted with XChaCha20-Poly1305 under BLAKE2s("cookie--" || responder static pub),
// nonce 24 random bytes, AAD = the initiation MAC1. Mirrors wireguard-go CookieChecker.
func makeCookieReply(initMsg []byte, respPub [32]byte) ([]byte, [16]byte, error) {
	var cookie [16]byte
	var nonce [24]byte
	if _, err := rand.Read(cookie[:]); err != nil {
		return nil, cookie, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, cookie, err
	}
	keyMaterial := append([]byte(WGLabelCookie), respPub[:]...)
	key := blake2s.Sum256(keyMaterial)
	aead, _ := chacha20poly1305.NewX(key[:])
	reply := make([]byte, 64)
	binary.LittleEndian.PutUint32(reply[0:], 3)
	binary.LittleEndian.PutUint32(reply[4:], binary.LittleEndian.Uint32(initMsg[4:8]))
	copy(reply[8:32], nonce[:])
	ct := aead.Seal(nil, nonce[:], cookie[:], initMsg[116:132])
	copy(reply[32:64], ct)
	return reply, cookie, nil
}

func hmac1(key, data []byte) [32]byte {
	mac := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	mac.Write(data)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func kdf1(key [32]byte, input []byte) [32]byte {
	prk := hmac1(key[:], input)
	return hmac1(prk[:], []byte{1})
}

func kdf2(key [32]byte, input []byte) (t0, t1 [32]byte) {
	prk := hmac1(key[:], input)
	t0 = hmac1(prk[:], []byte{1})
	var b [33]byte
	copy(b[:32], t0[:])
	b[32] = 2
	t1 = hmac1(prk[:], b[:])
	return
}

func kdf3(key [32]byte, input []byte) (t0, t1, t2 [32]byte) {
	prk := hmac1(key[:], input)
	t0 = hmac1(prk[:], []byte{1})
	var b [33]byte
	copy(b[:32], t0[:])
	b[32] = 2
	t1 = hmac1(prk[:], b[:])
	copy(b[:32], t1[:])
	b[32] = 3
	t2 = hmac1(prk[:], b[:])
	return
}

func mixHash(h [32]byte, data []byte) [32]byte {
	hh, _ := blake2s.New256(nil)
	hh.Write(h[:])
	hh.Write(data)
	var out [32]byte
	copy(out[:], hh.Sum(nil))
	return out
}

func clamp(sk [32]byte) [32]byte {
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64
	return sk
}

func pub(sk [32]byte) [32]byte {
	var out [32]byte
	curve25519.ScalarBaseMult(&out, &sk)
	return out
}

func dh(sk, pk [32]byte) [32]byte {
	var out [32]byte
	curve25519.ScalarMult(&out, &sk, &pk)
	return out
}

func seal(key [32]byte, nonce [12]byte, plain, ad []byte) []byte {
	aead, _ := chacha20poly1305.New(key[:])
	return aead.Seal(nil, nonce[:], plain, ad)
}

func open(key [32]byte, nonce [12]byte, ct, ad []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(key[:])
	return aead.Open(nil, nonce[:], ct, ad)
}

func pattern(base byte) [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = base + byte(i)
	}
	return s
}

func to32(b []byte) (out [32]byte) { copy(out[:], b); return }

type state struct {
	haveKeys    bool
	cookieSet   bool
	cookie      [16]byte
	sendKey     [32]byte
	recvKey     [32]byte
	remoteIndex uint32
	respIndex   uint32
	sendCtr     uint64
	chain       [32]byte
	hash        [32]byte
}

var respIndex uint32 = 0x00c0ffee

func handleInitiation(st *state, msg []byte, respPriv, respPub [32]byte) error {
	ck := blake2s.Sum256([]byte(NoiseConstruction))
	ih := mixHash(ck, []byte(WGIdentifier))
	hash := mixHash(ih, respPub[:])
	hash = mixHash(hash, msg[8:40])
	chain := kdf1(ck, msg[8:40])
	ss := dh(respPriv, to32(msg[8:40]))
	chain, key := kdf2(chain, ss[:])
	peerStatic, err := open(key, [12]byte{}, msg[40:88], hash[:])
	if err != nil {
		return fmt.Errorf("decrypt static: %w", err)
	}
	hash = mixHash(hash, msg[40:88])
	ss2 := dh(respPriv, to32(peerStatic))
	chain, key = kdf2(chain, ss2[:])
	if _, err = open(key, [12]byte{}, msg[88:116], hash[:]); err != nil {
		return fmt.Errorf("decrypt timestamp: %w", err)
	}
	hash = mixHash(hash, msg[88:116])
	st.chain = chain
	st.hash = hash
	st.remoteIndex = binary.LittleEndian.Uint32(msg[4:8])
	return nil
}

func createResponse(st *state, respPriv, respPub [32]byte, initEph []byte, initStatic []byte) ([]byte, error) {
	var ephPriv [32]byte
	if _, err := rand.Read(ephPriv[:]); err != nil {
		return nil, err
	}
	ephPriv = clamp(ephPriv)
	ephPub := pub(ephPriv)

	msg := make([]byte, 92)
	binary.LittleEndian.PutUint32(msg[0:], 2)
	binary.LittleEndian.PutUint32(msg[4:], respIndex)
	binary.LittleEndian.PutUint32(msg[8:], st.remoteIndex)
	copy(msg[12:], ephPub[:])

	chain := st.chain
	hash := st.hash
	hash = mixHash(hash, ephPub[:])
	chain = kdf1(chain, ephPub[:])
	ss1 := dh(ephPriv, to32(initEph))
	ss2 := dh(ephPriv, to32(initStatic))
	chain = kdf1(chain, ss1[:])
	chain = kdf1(chain, ss2[:])
	var psk [32]byte
	chain, tau, key := kdf3(chain, psk[:])
	hash = mixHash(hash, tau[:])
	emptyCT := seal(key, [12]byte{}, nil, hash[:])
	copy(msg[44:60], emptyCT)
	hash = mixHash(hash, emptyCT)

	// MAC1 over the first 60 bytes, keyed by the initiator's static public key.
	k := blake2s.Sum256(append([]byte(WGLabelMAC1), initStatic...))
	mac, _ := blake2s.New128(k[:])
	mac.Write(msg[:60])
	copy(msg[60:76], mac.Sum(nil))

	rRecv, rSend := kdf2(chain, nil) // responder: recv = t0 (initiator send), send = t1
	st.recvKey = rRecv
	st.sendKey = rSend
	st.haveKeys = true
	return msg, nil
}

func handleTransport(st *state, msg []byte, peer *net.UDPAddr, conn *net.UDPConn) bool {
	if len(msg) < 32 || binary.LittleEndian.Uint32(msg) != 4 {
		return false
	}
	if binary.LittleEndian.Uint32(msg[4:8]) != respIndex {
		fmt.Println("STUB transport: wrong receiver index")
		return false
	}
	ctr := binary.LittleEndian.Uint64(msg[8:16])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], ctr)
	plain, err := open(st.recvKey, nonce, msg[16:], nil)
	if err != nil {
		fmt.Println("STUB transport: open failed:", err)
		return false
	}
	fmt.Printf("STUB transport rx %d bytes (counter %d): %x\n", len(plain), ctr, plain)

	// Echo back with the responder's send key/counter.
	out := make([]byte, 16+len(plain)+16)
	binary.LittleEndian.PutUint32(out[0:], 4)
	binary.LittleEndian.PutUint32(out[4:], st.remoteIndex)
	binary.LittleEndian.PutUint64(out[8:], st.sendCtr)
	binary.LittleEndian.PutUint64(nonce[4:], st.sendCtr)
	copy(out[16:], seal(st.sendKey, nonce, plain, nil))
	st.sendCtr++
	if _, err := conn.WriteToUDP(out, peer); err != nil {
		fmt.Println("STUB transport: send failed:", err)
	}
	return true
}

func main() {
	listen := flag.String("listen", "127.0.0.1:45678", "UDP listen address")
	cookieMode := flag.Bool("cookie", false, "answer the first initiation with a cookie reply (type 3) and require MAC2 on the next one")
	flag.Parse()

	respPriv := clamp(pattern(0x50))
	respPub := pub(respPriv)
	fmt.Printf("STUB responder static pubkey: %x\n", respPub)

	addr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		panic(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	fmt.Printf("STUB listening on %s\n", *listen)

	st := &state{}
	buf := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		msg := buf[:n]
		if n < 4 {
			continue
		}
		switch binary.LittleEndian.Uint32(msg) {
		case 1:
			if n != 148 {
				continue
			}
			// MAC1: keyed BLAKE2s-128 over msg[:116] with key BLAKE2s("mac1----" || respPub).
			{
				mac1Key := blake2s.Sum256(append([]byte(WGLabelMAC1), respPub[:]...))
				want1 := macKeyed128(mac1Key[:], msg[:116])
				if !hmac.Equal(want1[:], msg[116:132]) {
					fmt.Println("STUB initiation: bad MAC1, dropped")
					continue
				}
			}
			if *cookieMode {
				valid2 := false
				if st.cookieSet {
					want2 := macKeyed128(st.cookie[:], msg[:132])
					valid2 = hmac.Equal(want2[:], msg[132:148])
				}
				if !valid2 {
					reply, cookie, err := makeCookieReply(msg, respPub)
					if err != nil {
						fmt.Println("STUB cookie reply:", err)
						continue
					}
					st.cookie = cookie
					st.cookieSet = true
					if _, err := conn.WriteToUDP(reply, peer); err != nil {
						fmt.Println("STUB cookie reply send:", err)
					}
					fmt.Println("STUB cookie reply sent (MAC2 required on the next initiation)")
					continue
				}
				fmt.Println("STUB initiation: MAC2 valid -> handshake response")
			}
			if err := handleInitiation(st, msg, respPriv, respPub); err != nil {
				fmt.Println("STUB initiation:", err)
				continue
			}
			// Recover the initiator static key for the response MAC1: replay the
			// decryption here (handleInitiation already validated it).
			var initStatic []byte
			{
				ck := blake2s.Sum256([]byte(NoiseConstruction))
				ih := mixHash(ck, []byte(WGIdentifier))
				h := mixHash(ih, respPub[:])
				h = mixHash(h, msg[8:40])
				ch := kdf1(ck, msg[8:40])
				ss := dh(respPriv, to32(msg[8:40]))
				ch, key := kdf2(ch, ss[:])
				initStatic, _ = open(key, [12]byte{}, msg[40:88], h[:])
			}
			resp, err := createResponse(st, respPriv, respPub, msg[8:40], initStatic)
			if err != nil {
				fmt.Println("STUB response:", err)
				continue
			}
			if _, err := conn.WriteToUDP(resp, peer); err != nil {
				fmt.Println("STUB response send:", err)
				continue
			}
			fmt.Printf("STUB handshake response sent (initiator index %d)\n", st.remoteIndex)
		case 4:
			if st.haveKeys {
				handleTransport(st, msg, peer, conn)
			}
		}
	}
}

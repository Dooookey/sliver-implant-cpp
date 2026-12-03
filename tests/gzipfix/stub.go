package main

// stub.go - offline stand-in for a Sliver HTTP C2 listener (regression only).
//
//   POST, no cookie : HTTPSessionInit (age key exchange) -> 200 + Set-Cookie,
//                     body = CipherCtx.Encrypt(session id)
//   POST, cookie    : CipherCtx.Decrypt(envelope) -> 202
//   GET,  cookie    : 200 with CipherCtx.Encrypt(envelope) (i.e. a 74 byte minisign
//                     signature followed by nonce||AEAD) or 204
//
// Configuration comes from the environment so the PowerShell harness can drive it
// without flag plumbing:
//   STUB_ADDR        listen address (default 127.0.0.1:9780)
//   STUB_SERVER_ID   age identity of the "server" (AGE-SECRET-KEY-1...)
//   STUB_PEER_ID     age identity of the "implant" (for the HMAC check)
//   STUB_COOKIE      cookie name (default "sid")
//   STUB_TASK        optional hex-encoded envelope to hand out on the first poll
//   STUB_SIGNER_PUB  path to write the minisign public key file for the build config
//   STUB_SIGN        "0" sends an unsigned (all zero) header instead of signing

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/chacha20poly1305"
)

var stubConnCounter int32

type stubSession struct {
	key []byte
	id  string
}

type stubState struct {
	mu       sync.Mutex
	sessions map[string]*stubSession
	serverID age.Identity
	peerID   string
	cookie   string
	queued   [][]byte
	sawPost  int
	signer   *stubSigner
	/* Burst driver (STUB_SHELL=1) and keep-alive accounting. */
	shellQueued  int
	tunnelFrames int
	shellInputAt int
	connSeq      int
	peakPerConn  int
	/* Beacon driver: remember the registered id, hand out one task, then watch for
	 * the result coming back on a later check-in. */
	beaconID             []byte
	beaconTaskSent       int
	beaconResultReported int
	/* Buffered-shell driver for beacon mode (STUB_BEACON_SHELL=1). */
	shellDrive *beaconShellDriver
}

// envelopeData returns Envelope.Data (field 3).
func envelopeData(env []byte) []byte {
	return stubParseFields(env).firstBytes(3)
}

func stubEncrypt(key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	var gz bytes.Buffer
	w, err := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+gz.Len()+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, gz.Bytes(), nil), nil
}

func stubDecrypt(key, ct []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	if len(ct) < aead.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	plaintext, err := aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], nil)
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(plaintext))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// stubInitKey extracts HTTPSessionInit.Key (field 1, length delimited).
func stubInitKey(msg []byte) ([]byte, error) {
	if len(msg) < 2 || msg[0] != 0x0a {
		return nil, fmt.Errorf("unexpected tag")
	}
	var l uint64
	var shift uint
	i := 1
	for ; i < len(msg); i++ {
		l |= uint64(msg[i]&0x7f) << shift
		if msg[i] < 0x80 {
			i++
			break
		}
		shift += 7
	}
	if int(l)+i > len(msg) || l != 32 {
		return nil, fmt.Errorf("bad key length %d", l)
	}
	return msg[i : i+int(l)], nil
}

// stubEnvelope extracts Envelope{ID=1, Type=2} with a minimal varint walk.
func stubEnvelope(b []byte) (id, typ uint64, ok bool) {
	i := 0
	for i < len(b) {
		key, n := uvarint2(b[i:])
		if n <= 0 {
			return 0, 0, false
		}
		i += n
		field := key >> 3
		wire := key & 7
		if wire == 0 {
			v, n2 := uvarint2(b[i:])
			if n2 <= 0 {
				return 0, 0, false
			}
			i += n2
			switch field {
			case 1:
				id = v
			case 2:
				typ = v
			}
			continue
		}
		if wire == 2 {
			l, n2 := uvarint2(b[i:])
			if n2 <= 0 || int(l)+i+n2 > len(b) {
				return 0, 0, false
			}
			i += n2 + int(l)
			continue
		}
		return 0, 0, false
	}
	return id, typ, true
}

func uvarint2(b []byte) (uint64, int) {	var v uint64
	var shift uint
	for i := 0; i < len(b); i++ {
		v |= uint64(b[i]&0x7f) << shift
		if b[i] < 0x80 {
			return v, i + 1
		}
		shift += 7
		if shift > 63 {
			return 0, -1
		}
	}
	return 0, -1
}
func (s *stubState) connState(r *http.Request) *stubConnState {
	if v := r.Context().Value(stubConnKeyT{}); v != nil {
		return v.(*stubConnState)
	}
	return &stubConnState{}
}

func (s *stubState) connIndex(r *http.Request) int {
	return s.connState(r).idx
}

// connRequestNo counts requests on the connection this request arrived on, which
// is the observable keep-alive effect (N requests, one TCP connection).
func (s *stubState) connRequestNo(r *http.Request) int32 {
	c := s.connState(r)
	n := atomic.AddInt32(&c.reqs, 1)
	s.mu.Lock()
	if int(n) > s.peakPerConn {
		s.peakPerConn = int(n)
	}
	s.mu.Unlock()
	return n
}

type stubConnState struct {
	idx  int
	reqs int32
}

type stubConnKeyT struct{}

func (s *stubState) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))

	var sess *stubSession
	if c, err := r.Cookie(s.cookie); err == nil {
		s.mu.Lock()
		sess = s.sessions[c.Value]
		s.mu.Unlock()
	}

	codec := stubCodecFor(r)
	if sess == nil {
		if r.Method != http.MethodPost || len(body) < 40 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		decoded, derr := codec.Decode(body)
		if derr != nil {
			fmt.Printf("STUB SESSION fail: decode %v\n", derr)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		dec, err := age.Decrypt(bytes.NewReader(append([]byte(ageMsgPrefix), decoded[32:]...)), s.serverID)
		if err != nil {
			fmt.Printf("STUB SESSION fail: age %v\n", err)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		plaintext, err := io.ReadAll(dec)
		if err != nil || len(plaintext) < 33 {
			fmt.Printf("STUB SESSION fail: short plaintext\n")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		digest := sha256.Sum256([]byte(s.peerID))
		mac := hmac.New(sha256.New, digest[:])
		mac.Write(plaintext[32:])
		if !hmac.Equal(mac.Sum(nil), plaintext[:32]) {
			fmt.Printf("STUB SESSION fail: hmac\n")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key, err := stubInitKey(plaintext[32:])
		if err != nil {
			fmt.Printf("STUB SESSION fail: init %v\n", err)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		idRaw := make([]byte, 16)
		if _, err := rand.Read(idRaw); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		id := hex.EncodeToString(idRaw)
		s.mu.Lock()
		s.sessions[id] = &stubSession{key: append([]byte(nil), key...), id: id}
		if task := os.Getenv("STUB_TASK"); task != "" && len(s.queued) == 0 {
			if raw, err := hex.DecodeString(task); err == nil {
				s.queued = append(s.queued, raw)
			}
		}
		s.mu.Unlock()

		resp, err := stubEncrypt(key, []byte(id))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: id, Path: "/"})
		w.WriteHeader(http.StatusOK)
		if enc, eerr := codec.Encode(resp); eerr == nil {
			_, _ = w.Write(enc)
		}
		fmt.Printf("STUB SESSION ok: %s\n", id)
		fmt.Printf("STUB ENCODER %s\n", codec.Name())
		return
	}

	switch r.Method {
	case http.MethodPost:
		raw, derr := codec.Decode(body)
		if derr != nil {
			fmt.Printf("STUB POST fail: decode %v\n", derr)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		plaintext, err := stubDecrypt(sess.key, raw)
		if err != nil {
			fmt.Printf("STUB POST fail: decrypt %v\n", err)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.mu.Lock()
		s.sawPost++
		firstPost := s.sawPost == 1
		s.mu.Unlock()
		reqOnConn := s.connRequestNo(r)
		fmt.Printf("STUB POST ok: %d bytes (conn=%d req=%d)\n", len(plaintext),
			s.connIndex(r), reqOnConn)
		if id, typ, ok := stubEnvelope(plaintext); ok && typ != 0 {
			if typ == 6 { // MsgLs
				fmt.Printf("STUB RESULT ok: type=%d id=%d\n", typ, id)
			} else if typ == stubMsgBeaconReg {
				// BeaconRegister{ID=1, Interval=2, Jitter=3, Name=...}
				f := stubParseFields(envelopeData(plaintext))
				id := f.firstBytes(1)
				fmt.Printf("STUB BEACON REGISTER ok: id=%q interval=%d jitter=%d\n",
					string(id), int64(f.varints[2]), int64(f.varints[3]))
				s.mu.Lock()
				if s.beaconID == nil && len(id) != 0 {
					s.beaconID = append([]byte(nil), id...)
				}
				s.mu.Unlock()
			} else if typ == stubMsgBeaconTasks {
				// BeaconTasks{ID=1, Tasks=2(repeated Envelope), NextCheckin=3}: on the
				// way up, field 2 carries the results the implant is reporting.
				f := stubParseFields(envelopeData(plaintext))
				results := f.count(2)
				fmt.Printf("STUB BEACON CHECKIN ok: tasks=%d\n", results)
				s.mu.Lock()
				beaconID := append([]byte(nil), f.firstBytes(1)...)
				var shellReply []byte
				if s.shellDrive != nil {
					shellReply = s.shellDrive.step(beaconID, f.bytes[2])
				}
				inject := s.shellDrive == nil && s.beaconTaskSent == 0 && results == 0 &&
					len(beaconID) != 0
				if inject {
					s.beaconTaskSent = 1
					s.queued = append(s.queued, stubBeaconTasksReply(beaconID))
				}
				if shellReply != nil {
					s.queued = append(s.queued, shellReply)
				}
				report := s.shellDrive == nil && results > 0 && s.beaconResultReported == 0
				if report {
					s.beaconResultReported = 1
				}
				s.mu.Unlock()
				if inject {
					fmt.Printf("STUB BEACON TASK queued: type=%d id=%d\n", stubBeaconTaskLsMsg,
						stubBeaconTaskID)
				}
				if report {
					fmt.Printf("STUB BEACON RESULT ok: results=%d\n", results)
				}
			} else if typ == stubMsgShell {
				fmt.Printf("STUB SHELL ok: type=%d id=%d\n", typ, id)
				s.mu.Lock()
				if s.shellInputAt == 0 {
					s.shellInputAt = 1
					s.queued = append(s.queued, stubShellInput(0, stubShellCommand()))
				}
				s.mu.Unlock()
			} else if typ == stubMsgTunnelData {
				s.mu.Lock()
				s.tunnelFrames++
				frames := s.tunnelFrames
				s.mu.Unlock()
				if frames <= 3 || frames%10 == 0 {
					fmt.Printf("STUB TUNNEL ok: frames=%d len=%d\n", frames, len(plaintext))
				}
				if frames == 5 {
					s.mu.Lock()
					peak := s.peakPerConn
					s.mu.Unlock()
					fmt.Printf("STUB BURST ok: frames=%d peak_per_conn=%d\n", frames, peak)
				}
			} else {
				fmt.Printf("STUB ENVELOPE ok: type=%d id=%d\n", typ, id)
			}
		}
		// The burst driver starts once the implant has registered: queue the shell
		// request so the first poll hands it out.
		if firstPost && stubShellEnabled() {
			s.mu.Lock()
			if s.shellQueued == 0 {
				s.shellQueued = 1
				s.queued = append(s.queued, stubShellReq())
			}
			s.mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	case http.MethodGet:
		// Malformed-response fixtures (B1 of the v0.18 plan): the implant must reject these
		// instead of hanging or silently dropping the poll. Enabled with STUB_MALFORMED.
		if mode := os.Getenv("STUB_MALFORMED"); mode != "" {
			writeMalformed(w, mode)
			fmt.Printf("STUB POLL malformed: %s\n", mode)
			return
		}
		s.mu.Lock()
		var task []byte
		if len(s.queued) > 0 {
			task = s.queued[0]
			s.queued = s.queued[1:]
		}
		s.mu.Unlock()
		if task == nil {
			// Emulate the listener's long poll: hold the request until a task shows
			// up or the deadline passes.
			deadline := time.Now().Add(stubPollTimeout())
			for task == nil && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
				s.mu.Lock()
				if len(s.queued) > 0 {
					task = s.queued[0]
					s.queued = s.queued[1:]
				}
				s.mu.Unlock()
			}
			if task == nil {
				w.WriteHeader(http.StatusNoContent)
				fmt.Printf("STUB POLL idle\n")
				return
			}
		}
		ct, err := stubEncrypt(sess.key, task)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// Mirror server/c2/http.go pollHandler: the response body is
		// encoder.Encode([74B minisign signature][ciphertext]).
		body := s.signer.seal(ct)
		w.WriteHeader(http.StatusOK)
		if enc, eerr := codec.Encode(body); eerr == nil {
			_, _ = w.Write(enc)
		}
		fmt.Printf("STUB POLL ok: %d bytes (signed=%v)\n", len(task), s.signer.sign)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func stubPollTimeout() time.Duration {
	ms := 5000
	if v := os.Getenv("STUB_POLL_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			ms = n
		}
	}
	return time.Duration(ms) * time.Millisecond
}

func runStub() {
	addr := os.Getenv("STUB_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9780"
	}
	serverIDText := os.Getenv("STUB_SERVER_ID")
	peerID := os.Getenv("STUB_PEER_ID")
	if serverIDText == "" || peerID == "" {
		fmt.Println("stub: STUB_SERVER_ID and STUB_PEER_ID are required")
		os.Exit(2)
	}
	identity, err := age.ParseX25519Identity(serverIDText)
	if err != nil {
		fmt.Println("stub: bad server identity:", err)
		os.Exit(2)
	}
	cookie := os.Getenv("STUB_COOKIE")
	if cookie == "" {
		cookie = "sid"
	}
	sign := os.Getenv("STUB_SIGN") != "0"
	signer := newStubSigner(serverIDText, sign)
	if pubPath := os.Getenv("STUB_SIGNER_PUB"); pubPath != "" {
		if err := os.WriteFile(pubPath, []byte(signer.publicKeyText()), 0o600); err != nil {
			fmt.Println("stub: cannot write the signer public key:", err)
			os.Exit(2)
		}
	}
	state := &stubState{
		sessions: map[string]*stubSession{},
		serverID: identity,
		peerID:   peerID,
		cookie:   cookie,
		signer:   signer,
	}
	if stubBeaconShellEnabled() {
		state.shellDrive = &beaconShellDriver{}
		fmt.Printf("STUB BEACON SHELL driver enabled\n")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", state.handle)
	fmt.Printf("STUB listening on %s (cookie %s, signing=%v)\n", addr, cookie, sign)
	// ConnContext gives every request a per-connection counter, which is how the
	// harness observes keep-alive (many requests, few connections).
	srv := &http.Server{
		Addr:    addr,
		Handler: mux,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			idx := int(atomic.AddInt32(&stubConnCounter, 1))
			return context.WithValue(ctx, stubConnKeyT{}, &stubConnState{idx: idx})
		},
	}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Println("stub:", err)
		os.Exit(1)
	}
}
// writeMalformed answers a poll with a broken HTTP response. Each case used to be able to
// stall the implant (30 s body timeout) or be dropped without a trace; the harness asserts
// the implant reports an error and keeps working.
func writeMalformed(w http.ResponseWriter, mode string) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer conn.Close()
	switch mode {
	case "bad-chunked":
		// Chunk length that overflows the implant's bounds: it must fail the read, not wait
		// for 0xFFFFFFFFFF bytes.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFF\r\nAAAA\r\n0\r\n\r\n"))
	case "bad-status":
		_, _ = conn.Write([]byte("HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n"))
	case "huge-header":
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-Junk: " + strings.Repeat("A", 32*1024) + "\r\nContent-Length: 0\r\n\r\n"))
	case "near-limit":
		/* Boundary, just inside the implant's 8 KiB read-ahead buffer: the whole header
		 * block is 8148 bytes (17 + 8 + 8100 + 2 + 19 + 2), so it MUST be accepted. */
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-Junk: " + strings.Repeat("A", 8100) + "\r\nContent-Length: 0\r\n\r\n"))
	case "over-limit":
		/* Boundary, just outside: 8248 bytes, which does not fit the buffer, so the implant
		 * must refuse it and say so instead of pretending the link dropped. */
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-Junk: " + strings.Repeat("A", 8200) + "\r\nContent-Length: 0\r\n\r\n"))
	case "short-body":
		// Claims 100 bytes, sends 10 then closes: a truncated Content-Length body.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789"))
	case "garbage":
		_, _ = conn.Write([]byte("NOT-HTTP\r\n\r\n"))
	default:
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	}
	_ = conn.Close()
}
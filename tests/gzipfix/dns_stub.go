package main

// dns_stub.go - offline stand-in for a Sliver DNS C2 listener (regression only).
//
// It speaks the same conversation the real server does (server/c2/dns.go):
//
//   query  = base32(dnspb.DNSMessage) split into <=63 char labels + "." + parent
//   answer = TXT record whose strings concatenate to base64(payload), base64 being
//            Sliver's custom alphabet. A answers only carry a CRC32 ack.
//
//   INIT             TXT  [32B peer pubkey digest][age(payload)] -> TXT with the
//                         signed+encrypted 4 byte session id
//   DATA_FROM_IMPLANT A   ciphertext chunks of one envelope      -> A (ack)
//   POLL             TXT  -> TXT DNSMessage{MANIFEST, ID, Size}
//   DATA_TO_IMPLANT  TXT  -> TXT DNSMessage{Data} for [Start,Stop)
//   CLEAR            A    -> A (ack)
//
// Configuration (environment):
//   STUB_DNS_ADDR     udp listen address (default 127.0.0.1:5353)
//   STUB_DNS_PARENT   parent domain (default smoke.test)
//   STUB_SERVER_ID    age identity of the "server"
//   STUB_PEER_ID      age identity of the "implant" (HMAC check)
//   STUB_TASK         optional hex envelope handed out on the first poll
//   STUB_SIGN         0 = send unsigned poll bodies (negative case)
//   STUB_SIGNER_PUB   path to write the minisign public key file

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"filippo.io/age"
)

type dnsStubSession struct {
	key []byte
}

type dnsStub struct {
	dropBlock     int
	downloadCount int
	// v0.21: Starts whose first upload is swallowed (simulated in-transit loss).
	dropUpstream map[uint32]bool
	droppedOnce  map[uint32]bool
	mu       sync.Mutex
	serverID age.Identity
	peerID   string
	parent   string
	signer   *stubSigner
	base32   stubCodec
	base64   stubCodec
	sessions map[uint32]*dnsStubSession
	inits    map[uint32]*pendingDNSInit
	incoming map[uint32]*pendingDNSInit
	outgoing map[uint32][]byte
	queued   [][]byte
	taskSent bool
	nextID   uint32
	msgID    uint32
}

type pendingDNSInit struct {
	size  uint32
	data  []byte
	got   uint32
	saw   int
	owned bool
	// v0.21: received ranges, so the stub can report what never arrived. A byte counter
	// would be fooled by duplicates, exactly like the server was before A2.
	parts map[uint32][]byte
	// done marks an envelope the stub already forwarded. Keeping the state (instead of
	// deleting it) matters: the implant re-asks the last chunk to confirm, and a freshly
	// created pending would report the whole envelope as missing.
	done bool
}

/* --- DNS wire helpers ---------------------------------------------------- */
func dnsParseQuestion(pkt []byte) (string, uint16, bool) {
	if len(pkt) < 13 {
		return "", 0, false
	}
	qd := binary.BigEndian.Uint16(pkt[4:6])
	if qd != 1 {
		return "", 0, false
	}
	pos := 12
	var labels []string
	for pos < len(pkt) {
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(pkt) {
		return "", 0, false
	}
	qtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
	return strings.Join(labels, "."), qtype, true
}

// dnsBuildAnswer echoes the question and appends one answer record.
func dnsBuildAnswer(query []byte, rcode int, qtype uint16, rdata []byte) []byte {
	out := make([]byte, 12)
	copy(out[0:2], query[0:2]) // transaction id
	binary.BigEndian.PutUint16(out[2:4], 0x8580|uint16(rcode)) // QR|AA|RD|RA
	binary.BigEndian.PutUint16(out[4:6], 1)                    // qdcount
	if rdata != nil {
		binary.BigEndian.PutUint16(out[6:8], 1) // ancount
	}
	// Copy the question section verbatim (header 12 bytes + name + type + class).
	pos := 12
	for pos < len(query) {
		l := int(query[pos])
		pos++
		if l == 0 {
			pos += 4
			break
		}
		pos += l
	}
	out = append(out, query[12:pos]...)
	if rdata == nil {
		return out
	}
	out = append(out, 0xc0, 0x0c) // name: pointer to offset 12
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], qtype)
	binary.BigEndian.PutUint16(fixed[2:4], 1) // IN
	binary.BigEndian.PutUint32(fixed[4:8], 0) // ttl
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
	out = append(out, fixed[:]...)
	out = append(out, rdata...)
	return out
}

// dnsTXT wraps a payload into TXT rdata as 254 byte character-strings.
func dnsTXT(payload []byte) []byte {
	var out []byte
	for start := 0; start < len(payload); start += 254 {
		stop := start + 254
		if stop > len(payload) {
			stop = len(payload)
		}
		out = append(out, byte(stop-start))
		out = append(out, payload[start:stop]...)
	}
	return out
}

/* --- conversation -------------------------------------------------------- */
func (s *dnsStub) subdataOf(qname string) (string, bool) {
	suffix := "." + s.parent
	if !strings.HasSuffix(qname, suffix) {
		return "", false
	}
	sub := strings.TrimSuffix(qname, suffix)
	return strings.ReplaceAll(sub, ".", ""), true
}

func (s *dnsStub) decode(qname string) ([]byte, uint32, error) {
	sub, ok := s.subdataOf(qname)
	if !ok {
		return nil, 0, fmt.Errorf("not a c2 subdomain")
	}
	raw, err := s.base32.Decode([]byte(strings.ToLower(sub)))
	if err != nil {
		return nil, 0, err
	}
	return raw, crc32.ChecksumIEEE(raw), nil
}

func (s *dnsStub) handle(pkt []byte) []byte {
	qname, qtype, ok := dnsParseQuestion(pkt)
	if !ok {
		fmt.Printf("STUB DNS: malformed query (%d bytes)\n", len(pkt))
		return nil
	}
	raw, checksum, err := s.decode(qname)
	if err != nil {
		fmt.Printf("STUB DNS: cannot decode %q: %v\n", qname, err)
		return dnsBuildAnswer(pkt, 3, qtype, nil) // NXDOMAIN
	}
	var msg dnspbMessage
	if err := msg.unmarshal(raw); err != nil {
		fmt.Printf("STUB DNS: bad message: %v\n", err)
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	fmt.Printf("STUB DNS QUERY: type=%d qtype=%d id=%d start=%d stop=%d size=%d\n", msg.Type, qtype,
		msg.ID, msg.Start, msg.Stop, msg.Size)
	s.mu.Lock()
	defer s.mu.Unlock()

	switch msg.Type {
	case dnsTypeINIT:
		return s.handleInit(pkt, qtype, &msg)
	case dnsTypeDataFromImplant:
		return s.handleUpload(pkt, qtype, &msg, checksum)
	case dnsTypePoll:
		return s.handlePoll(pkt, qtype, &msg)
	case dnsTypeDataToImplant:
		return s.handleDownload(pkt, qtype, &msg)
	case dnsTypeClear:
		delete(s.outgoing, msg.ID)
		fmt.Printf("STUB DNS CLEAR ok: id=%d\n", msg.ID)
		return dnsBuildAnswer(pkt, 0, 1, []byte{0, 0, 0, 0})
	}
	return dnsBuildAnswer(pkt, 3, qtype, nil)
}

func (s *dnsStub) handleInit(pkt []byte, qtype uint16, msg *dnspbMessage) []byte {
	sessionID := msg.ID & 0x00ffffff
	if sessionID == 0 || msg.Size <= 32 {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	sess, ok := s.sessions[sessionID]
	if !ok {
		pending, exists := s.inits[msg.ID]
		if !exists {
			pending = &pendingDNSInit{size: msg.Size, data: make([]byte, msg.Size)}
			s.inits[msg.ID] = pending
		}
		copy(pending.data[msg.Start:], msg.Data)
		pending.got += uint32(len(msg.Data))
		if pending.got < pending.size {
			return dnsBuildAnswer(pkt, 0, qtype, nil)
		}
		delete(s.inits, msg.ID)
		// [32B digest][age(payload)]
		if len(pending.data) < 33 {
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		dec, derr := age.Decrypt(bytes.NewReader(append([]byte(ageMsgPrefix), pending.data[32:]...)),
			s.serverID)
		if derr != nil {
			fmt.Printf("STUB DNS INIT fail: age %v\n", derr)
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		plaintext, rerr := io.ReadAll(dec)
		if rerr != nil || len(plaintext) < 33 {
			fmt.Printf("STUB DNS INIT fail: short plaintext\n")
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		// Verify the HMAC the implant wrote with its peer key.
		digest := sha256Of(s.peerID)
		if !verifyHMAC(digest, plaintext[:32], plaintext[32:]) {
			fmt.Printf("STUB DNS INIT fail: hmac\n")
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		key := plaintext[32:]
		if len(key) != 32 {
			fmt.Printf("STUB DNS INIT fail: key length %d\n", len(key))
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		sess = &dnsStubSession{key: append([]byte(nil), key...)}
		s.sessions[sessionID] = sess
		fmt.Printf("STUB DNS INIT ok: session=%d\n", sessionID)
	}
	// 4 byte session id, signed and encrypted like the server does.
	idBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(idBuf, sessionID)
	ct, err := stubEncrypt(sess.key, idBuf)
	if err != nil {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	body := s.signer.seal(ct)
	enc, err := s.base64.Encode(body)
	if err != nil {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	return dnsBuildAnswer(pkt, 0, 16, dnsTXT(enc))
}


// stubMissingRanges mirrors the server's range arithmetic: gaps in [0, size) given the
// chunks received so far, at most max entries (more than max collapses to [0, size)).
func stubMissingRanges(parts map[uint32][]byte, size uint32, max int) []stubMissingRange {
	type rng struct{ start, stop uint32 }
	ranges := make([]rng, 0, len(parts))
	for start, data := range parts {
		if len(data) == 0 || start >= size {
			continue
		}
		stop := start + uint32(len(data))
		if stop > size {
			stop = size
		}
		ranges = append(ranges, rng{start, stop})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	merged := make([]rng, 0, len(ranges))
	for _, r := range ranges {
		if n := len(merged); n > 0 && r.start <= merged[n-1].stop {
			if r.stop > merged[n-1].stop {
				merged[n-1].stop = r.stop
			}
			continue
		}
		merged = append(merged, r)
	}
	var gaps []stubMissingRange
	cursor := uint32(0)
	for _, r := range merged {
		if r.start > cursor {
			gaps = append(gaps, stubMissingRange{cursor, r.start})
		}
		if r.stop > cursor {
			cursor = r.stop
		}
	}
	if cursor < size {
		gaps = append(gaps, stubMissingRange{cursor, size})
	}
	if len(gaps) > max {
		return []stubMissingRange{{0, size}}
	}
	return gaps
}

// shouldDropUpstream reports whether this Start's upload must be swallowed this time.
// Only the FIRST request per Start is dropped: the resend has to be accepted, otherwise the
// fixture would model a permanently broken link instead of a lost packet.
func (s *dnsStub) shouldDropUpstream(start uint32) bool {
	if s.dropUpstream == nil || !s.dropUpstream[start] || s.droppedOnce[start] {
		return false
	}
	s.droppedOnce[start] = true
	return true
}

func (s *dnsStub) handleUpload(pkt []byte, qtype uint16, msg *dnspbMessage, checksum uint32) []byte {
	sessID := msg.ID & 0x00ffffff
	sess, ok := s.sessions[sessID]
	if !ok {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	pending, exists := s.incoming[msg.ID]
	if !exists {
		pending = &pendingDNSInit{size: msg.Size, data: make([]byte, msg.Size),
			parts: map[uint32][]byte{}}
		s.incoming[msg.ID] = pending
	}
	/* STUB_DROP_UPSTREAM_BLOCK=<start,...>: swallow the FIRST request for these Starts so
	 * they never arrive, then accept the implant's resend. That is an in-transit loss, the
	 * only failure the old protocol could not see (docs/refactor/46). */
	if s.shouldDropUpstream(msg.Start) {
		fmt.Printf("STUB DNS DROP UPSTREAM: start=%d (ignored, not stored)\n", msg.Start)
		return dnsBuildAnswer(pkt, 0, 1, make([]byte, 4))
	}
	copy(pending.data[msg.Start:], msg.Data)
	pending.parts[msg.Start] = append([]byte(nil), msg.Data...)
	pending.got = 0
	for _, part := range pending.parts {
		pending.got += uint32(len(part))
	}
	if pending.got >= pending.size {
		pending.done = true
		plaintext, err := stubDecrypt(sess.key, pending.data)
		if err != nil {
			fmt.Printf("STUB DNS UPLOAD fail: decrypt %v\n", err)
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		if id, typ, ok := stubEnvelope(plaintext); ok && typ != 0 {
			if typ == 6 {
				fmt.Printf("STUB DNS RESULT ok: type=%d id=%d\n", typ, id)
			} else {
				fmt.Printf("STUB DNS ENVELOPE ok: type=%d id=%d\n", typ, id)
			}
		}
		if !s.taskSent {
			s.taskSent = true
			if task := os.Getenv("STUB_TASK"); task != "" {
				if raw, err := hex.DecodeString(task); err == nil {
					s.queued = append(s.queued, raw)
				}
			}
		}
	}
	if qtype == 16 {
		/* v0.21: the implant asks its last chunk over TXT to learn what never arrived. */
		var missing []stubMissingRange
		if !pending.done {
			missing = stubMissingRanges(pending.parts, pending.size, 4)
		}
		answer := dnspbMessage{
			Type:    dnsTypeManifest,
			ID:      msg.ID,
			Size:    pending.size,
			Missing: missing,
		}
		encoded, err := s.base64.Encode(answer.marshal())
		if err != nil {
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		if len(answer.Missing) != 0 {
			fmt.Printf("STUB DNS MISSING: id=%d ranges=%v\n", msg.ID, answer.Missing)
		}
		return dnsBuildAnswer(pkt, 0, 16, dnsTXT(encoded))
	}
	ack := make([]byte, 4)
	binary.LittleEndian.PutUint32(ack, checksum)
	return dnsBuildAnswer(pkt, 0, 1, ack)
}

func (s *dnsStub) handlePoll(pkt []byte, qtype uint16, msg *dnspbMessage) []byte {
	sessID := msg.ID & 0x00ffffff
	sess, ok := s.sessions[sessID]
	if !ok {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	var outID uint32
	var outLen uint32
	if len(s.queued) > 0 {
		env := s.queued[0]
		s.queued = s.queued[1:]
		ct, err := stubEncrypt(sess.key, env)
		if err != nil {
			return dnsBuildAnswer(pkt, 3, qtype, nil)
		}
		s.nextID++
		outID = (s.nextID << 24) | sessID
		s.outgoing[outID] = s.signer.seal(ct)
		outLen = uint32(len(s.outgoing[outID]))
		fmt.Printf("STUB DNS POLL ok: msg=%d bytes=%d\n", outID, outLen)
	}
	var man dnspbMessage
	man.Type = dnsTypeManifest
	man.ID = outID
	man.Size = outLen
	body := man.marshal()
	enc, err := s.base64.Encode(body)
	if err != nil {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	return dnsBuildAnswer(pkt, 0, 16, dnsTXT(enc))
}

func (s *dnsStub) handleDownload(pkt []byte, qtype uint16, msg *dnspbMessage) []byte {
	// Observation point: proves whether a type=7 query reached the stub at all. A block
	// fetch that never shows up here means the implant never managed to send it.
	fmt.Printf("STUB DNS BLOCK req: id=%d start=%d stop=%d size=%d #%d drop=%d\n", msg.ID, msg.Start,
		msg.Stop, msg.Size, s.downloadCount+1, s.dropBlock)
	// Block-drop fixture (v0.19 C4): STUB_DROP_BLOCK=<k> answers NXDOMAIN to the first k
	// requests for the block at start 0. A healthy fetch asks exactly once, so "drop the
	// n-th request" can never fire; dropping a *block* k times is what walks the implant
	// through dns_ask()'s 3 internal attempts and then the outer per-block retry.
	if s.dropBlock > 0 && msg.Start == 0 && s.downloadCount < s.dropBlock {
		s.downloadCount++
		fmt.Printf("STUB DNS DROP BLOCK: #%d start=%d (nxdomain)\n", s.downloadCount, msg.Start)
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	blob, ok := s.outgoing[msg.ID]
	if !ok {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	if msg.Stop > uint32(len(blob)) {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	// Mirror the real listener exactly: server/c2/dns.go answers DATA_TO_IMPLANT with
	// DNSMessage{Start: msg.Start, Data: data} and nothing else. An earlier stub also echoed
	// Type/ID/Stop, which let an over-strict implant check pass here while failing against
	// the real server (that is exactly what broke the DNS soak in nightly).
	var chunk dnspbMessage
	chunk.Start = msg.Start
	chunk.Data = blob[msg.Start:msg.Stop]
	body := chunk.marshal()
	enc, err := s.base64.Encode(body)
	if err != nil {
		return dnsBuildAnswer(pkt, 3, qtype, nil)
	}
	return dnsBuildAnswer(pkt, 0, 16, dnsTXT(enc))
}

func runDNSStub() {
	addr := os.Getenv("STUB_DNS_ADDR")
	if addr == "" {
		addr = "127.0.0.1:5353"
	}
	parent := os.Getenv("STUB_DNS_PARENT")
	if parent == "" {
		parent = "smoke.test"
	}
	serverIDText := os.Getenv("STUB_SERVER_ID")
	peerID := os.Getenv("STUB_PEER_ID")
	if serverIDText == "" || peerID == "" {
		fmt.Println("dns stub: STUB_SERVER_ID and STUB_PEER_ID are required")
		os.Exit(2)
	}
	identity, err := age.ParseX25519Identity(serverIDText)
	if err != nil {
		fmt.Println("dns stub: bad server identity:", err)
		os.Exit(2)
	}
	sign := os.Getenv("STUB_SIGN") != "0"
	signer := newStubSigner(serverIDText, sign)
	if pubPath := os.Getenv("STUB_SIGNER_PUB"); pubPath != "" {
		if err := os.WriteFile(pubPath, []byte(signer.publicKeyText()), 0o600); err != nil {
			fmt.Println("dns stub: cannot write the signer public key:", err)
			os.Exit(2)
		}
	}
	dropBlock := 0
	if v := os.Getenv("STUB_DROP_BLOCK"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			dropBlock = n
		}
	}
	dropUpstream := map[uint32]bool{}
	if v := os.Getenv("STUB_DROP_UPSTREAM_BLOCK"); v != "" {
		for _, part := range strings.Split(v, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && n >= 0 {
				dropUpstream[uint32(n)] = true
			}
		}
	}
	stub := &dnsStub{
		dropBlock:    dropBlock,
		dropUpstream: dropUpstream,
		droppedOnce:  map[uint32]bool{},
		serverID:  identity,
		peerID:   peerID,
		parent:   parent,
		signer:   signer,
		base32:   stubBuiltinCodec("base32"),
		base64:   stubBuiltinCodec("base64"),
		sessions: map[uint32]*dnsStubSession{},
		inits:    map[uint32]*pendingDNSInit{},
		incoming: map[uint32]*pendingDNSInit{},
		outgoing: map[uint32][]byte{},
	}
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		fmt.Println("dns stub:", err)
		os.Exit(1)
	}
	fmt.Printf("STUB DNS listening on %s (parent %s, signing=%v, drop_block=%d, drop_upstream=%d)\n",
		addr, parent, sign, dropBlock, len(dropUpstream))
	buf := make([]byte, 4096)
	for {
		n, peer, rerr := conn.ReadFrom(buf)
		if rerr != nil {
			fmt.Println("dns stub: read:", rerr)
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		resp := stub.handle(query)
		if resp != nil {
			_, _ = conn.WriteTo(resp, peer)
		}
	}
}

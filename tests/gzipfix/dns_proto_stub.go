package main

// dns_proto_stub.go - dnspb.DNSMessage codec + small crypto helpers for the DNS stub.
//
// protobuf/dnspb/dns.proto:
//   DNSMessage { Type=1(enum) ID=2 Start=3 Stop=4 Size=5 Data=6(bytes) }

import (
	"crypto/hmac"
	"crypto/sha256"
)

const (
	dnsTypeNOP            = 0
	dnsTypeINIT           = 2
	dnsTypePoll           = 3
	dnsTypeCLOSE          = 4
	dnsTypeManifest       = 6
	dnsTypeDataToImplant  = 7
	dnsTypeDataFromImplant = 8
	dnsTypeClear          = 9
)

// stubMissingRange mirrors dnspb.MissingRange (v0.21).
type stubMissingRange struct {
	Start uint32
	Stop  uint32
}

type dnspbMessage struct {
	Type  uint32
	ID    uint32
	Start uint32
	Stop  uint32
	Size  uint32
	Data  []byte
	// v0.21: field 7, only ever set on the answer to the implant's last upstream chunk.
	Missing []stubMissingRange
}

func (m *dnspbMessage) marshal() []byte {
	var b []byte
	b = stubFieldVarint(b, 1, uint64(m.Type))
	b = stubFieldVarint(b, 2, uint64(m.ID))
	b = stubFieldVarint(b, 3, uint64(m.Start))
	b = stubFieldVarint(b, 4, uint64(m.Stop))
	b = stubFieldVarint(b, 5, uint64(m.Size))
	if len(m.Data) != 0 {
		b = stubFieldBytes(b, 6, m.Data)
	}
	for _, r := range m.Missing {
		var sub []byte
		sub = stubFieldVarint(sub, 1, uint64(r.Start))
		sub = stubFieldVarint(sub, 2, uint64(r.Stop))
		b = stubFieldBytes(b, 7, sub)
	}
	return b
}

func (m *dnspbMessage) unmarshal(b []byte) error {
	f := stubParseFields(b)
	m.Type = uint32(f.varints[1])
	m.ID = uint32(f.varints[2])
	m.Start = uint32(f.varints[3])
	m.Stop = uint32(f.varints[4])
	m.Size = uint32(f.varints[5])
	m.Data = f.firstBytes(6)
	return nil
}

func sha256Of(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// verifyHMAC checks the 32 byte HMAC the implant writes with its peer key.
func verifyHMAC(key [32]byte, mac, payload []byte) bool {
	h := hmac.New(sha256.New, key[:])
	h.Write(payload)
	return hmac.Equal(h.Sum(nil), mac)
}

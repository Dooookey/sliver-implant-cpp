package main

// stub_shell.go - minimal protobuf builders and the burst driver for the stub.
//
// The burst driver exists to exercise the C port's batched flush: it hands the
// implant a shell request, feeds one command into it, and then watches the
// implant's TunnelData POSTs arrive. Many frames leaving in few writes is exactly
// what the send coalescing in http_session.c is supposed to produce.
//
//   STUB_SHELL=1                     drive the shell burst after registration
//   STUB_SHELL_CMD="dir /s /b ..."   command fed to the child (default: a loop)

import (
	"os"
)

const (
	stubMsgShellReq     = 20
	stubMsgShell        = 21
	stubMsgTunnelData   = 22
	stubMsgTunnelClose  = 23
	stubShellTunnel     = 4242
	stubMsgBeaconReg    = 93
	stubMsgBeaconTasks  = 94
	stubBeaconTaskID    = 7
	stubBeaconTaskLsMsg = 5
)

// stubFields is the minimal protobuf reader the beacon checks need: scalars by
// field number and every length-delimited occurrence (repeated fields).
type stubFields struct {
	varints map[uint64]uint64
	bytes   map[uint64][][]byte
}

func stubParseFields(b []byte) stubFields {
	f := stubFields{varints: map[uint64]uint64{}, bytes: map[uint64][][]byte{}}
	i := 0
	for i < len(b) {
		key, n := uvarint2(b[i:])
		if n <= 0 {
			break
		}
		i += n
		field := key >> 3
		switch key & 7 {
		case 0:
			v, n2 := uvarint2(b[i:])
			if n2 <= 0 {
				return f
			}
			i += n2
			f.varints[field] = v
		case 2:
			l, n2 := uvarint2(b[i:])
			if n2 <= 0 || int(l)+i+n2 > len(b) {
				return f
			}
			i += n2
			f.bytes[field] = append(f.bytes[field], b[i:i+int(l)])
			i += int(l)
		case 1:
			if i+8 > len(b) {
				return f
			}
			i += 8
		case 5:
			if i+4 > len(b) {
				return f
			}
			i += 4
		default:
			return f
		}
	}
	return f
}

func (f stubFields) firstBytes(field uint64) []byte {
	if v, ok := f.bytes[field]; ok && len(v) > 0 {
		return v[0]
	}
	return nil
}

func (f stubFields) count(field uint64) int { return len(f.bytes[field]) }

// stubBeaconTasksReply builds BeaconTasks{ID=1, Tasks=2(repeated Envelope),
// NextCheckin=3} carrying one Ls request, which is what a listener sends back on
// a check-in that has nothing pending.
func stubBeaconTasksReply(beaconID []byte) []byte {
	lsTask := stubEnvelopeBytes(stubBeaconTaskID, stubBeaconTaskLsMsg,
		stubFieldBytes(nil, 1, []byte(".")))
	var b []byte
	b = stubFieldBytes(b, 1, beaconID)
	b = stubFieldBytes(b, 2, lsTask)
	b = stubFieldVarint(b, 3, 1)
	return stubEnvelopeBytes(0, stubMsgBeaconTasks, b)
}

func stubUvarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func stubFieldVarint(buf []byte, field, v uint64) []byte {
	if v == 0 {
		return buf
	}
	buf = stubUvarint(buf, field<<3)
	return stubUvarint(buf, v)
}

func stubFieldBytes(buf []byte, field uint64, data []byte) []byte {
	buf = stubUvarint(buf, field<<3|2)
	buf = stubUvarint(buf, uint64(len(data)))
	return append(buf, data...)
}

// stubEnvelopeBytes builds Envelope{ID=1, Type=2, Data=3}.
func stubEnvelopeBytes(id, typ uint64, data []byte) []byte {
	var b []byte
	b = stubFieldVarint(b, 1, id)
	b = stubFieldVarint(b, 2, typ)
	b = stubFieldBytes(b, 3, data)
	return b
}

// stubShellReq builds ShellReq{Path=1, TunnelID=8} for cmd.exe.
func stubShellReq() []byte {
	var b []byte
	b = stubFieldBytes(b, 1, []byte("cmd.exe"))
	b = stubFieldVarint(b, 8, stubShellTunnel)
	return stubEnvelopeBytes(1000, stubMsgShellReq, b)
}

// stubShellInput builds TunnelData{Data=1, Sequence=3, TunnelID=8}: the command
// the operator would type into the interactive shell.
func stubShellInput(seq uint64, cmd string) []byte {
	var b []byte
	b = stubFieldBytes(b, 1, []byte(cmd))
	b = stubFieldVarint(b, 3, seq)
	b = stubFieldVarint(b, 8, stubShellTunnel)
	return stubEnvelopeBytes(0, stubMsgTunnelData, b)
}

// stubTunnelCloseInput builds TunnelData{Closed=2, Sequence=3, TunnelID=8}: the
// peer closed stdin, so the child exits and the reader sends MsgTunnelClose.
func stubTunnelCloseInput(seq, tunnel uint64) []byte {
	var b []byte
	b = stubFieldVarint(b, 2, 1)
	b = stubFieldVarint(b, 3, seq)
	b = stubFieldVarint(b, 8, tunnel)
	return stubEnvelopeBytes(0, stubMsgTunnelData, b)
}

func stubShellEnabled() bool { return os.Getenv("STUB_SHELL") == "1" }

func stubShellCommand() string {
	if v := os.Getenv("STUB_SHELL_CMD"); v != "" {
		return v
	}
	// ~25 KB of output. The child's pipe is read in small chunks (measured ~113
	// bytes per TunnelData frame), so this is roughly 200 frames: comfortably more
	// than the beacon result queue can hold (64), which forces the reader to park
	// on the backpressure condition, while still draining in a few check-ins.
	return "for /L %i in (1,1,600) do @echo 0123456789012345678901234567890123456789\r\n"
}

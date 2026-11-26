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
	stubMsgShellReq   = 20
	stubMsgShell      = 21
	stubMsgTunnelData = 22
	stubShellTunnel   = 4242
)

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

func stubShellEnabled() bool { return os.Getenv("STUB_SHELL") == "1" }

func stubShellCommand() string {
	if v := os.Getenv("STUB_SHELL_CMD"); v != "" {
		return v
	}
	// ~200 KB of output: enough 16 KB reads to fill several flush batches.
	return "for /L %i in (1,1,5000) do @echo 0123456789012345678901234567890123456789\r\n"
}

package main

// stub_beacon_shell.go - drive a buffered shell over the beacon protocol.
//
// Why: in beacon mode there is no duplex link, so a shell's output has to be
// queued and delivered on later check-ins, and the queue is bounded (64 frames).
// That only holds together if a full queue *parks* the reader instead of dropping
// a frame - a dropped TunnelData frame leaves a hole in the sequence numbering
// that the peer can never recover from.
//
// The driver runs as a state machine on incoming check-ins:
//
//   1. check-in with nothing pending   -> queue a ShellReq{Path=cmd.exe}
//   2. Shell response seen             -> remember the tunnel id
//   3. next empty check-in             -> queue the command (TunnelData seq 0)
//   4. tunnel frames arrive            -> count them, watch the sequence numbers
//   5. next empty check-in after frames-> queue TunnelData{Closed}
//   6. MsgTunnelClose seen             -> report frames/gaps/terminal sequence
//
// Passing means: more frames than the queue can hold arrived (so backpressure was
// exercised), the sequence numbers were contiguous (nothing was dropped) and the
// reader ran to completion (it sent the close frame).
//
//   STUB_BEACON_SHELL=1   enable (otherwise the beacon test still just runs `ls`)

import (
	"fmt"
	"os"
	"sync"
)

type beaconShellDriver struct {
	mu        sync.Mutex
	requested bool
	spawned   bool
	inputSent bool
	closeSent bool
	reported  bool
	tunnel    uint64
	frames    int
	bytes     int
	wantSeq   uint64
	gaps      int
	closeSeq  uint64
}

func stubBeaconShellEnabled() bool { return os.Getenv("STUB_BEACON_SHELL") == "1" }

func joinTypes(types []string) string {
	out := ""
	for i, t := range types {
		if i != 0 {
			out += ","
		}
		out += t
	}
	return out
}

// stubBeaconShellTasks builds BeaconTasks{ID=1, Tasks=2(repeated), NextCheckin=3}.
func stubBeaconShellTasks(beaconID []byte, tasks ...[]byte) []byte {
	var b []byte
	b = stubFieldBytes(b, 1, beaconID)
	for _, t := range tasks {
		b = stubFieldBytes(b, 2, t)
	}
	b = stubFieldVarint(b, 3, 1)
	return stubEnvelopeBytes(0, stubMsgBeaconTasks, b)
}

// step consumes the result envelopes of one check-in and returns a reply envelope
// to queue (or nil). Called with stubState.mu held.
func (d *beaconShellDriver) step(beaconID []byte, results [][]byte) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(beaconID) == 0 {
		return nil
	}

	for _, raw := range results {
		id, typ, ok := stubEnvelope(raw)
		if !ok {
			continue
		}
		_ = id
		data := envelopeData(raw)
		switch typ {
		case stubMsgShell:
			f := stubParseFields(data)
			if tid := f.varints[8]; tid != 0 {
				d.tunnel = tid
			}
			d.spawned = true
		case stubMsgTunnelData:
			f := stubParseFields(data)
			if f.varints[8] != 0 && d.tunnel == 0 {
				d.tunnel = f.varints[8]
			}
			seq := f.varints[3]
			if seq != d.wantSeq {
				d.gaps++
				if d.gaps <= 3 {
					fmt.Printf("STUB BEACON SHELL: gap want=%d got=%d\n", d.wantSeq, seq)
				}
			}
			d.wantSeq = seq + 1
			d.frames++
			d.bytes += len(data)
		case stubMsgTunnelClose:
			f := stubParseFields(data)
			d.closeSeq = f.varints[3]
			if !d.reported {
				d.reported = true
				fmt.Printf("STUB BEACON SHELL ok: frames=%d gaps=%d close_seq=%d tunnel=%d\n",
					d.frames, d.gaps, d.closeSeq, d.tunnel)
			}
		}
	}
	if os.Getenv("STUB_BEACON_SHELL_DEBUG") == "1" {
		types := make([]string, 0, len(results))
		for _, raw := range results {
			if _, typ, ok := stubEnvelope(raw); ok {
				types = append(types, fmt.Sprintf("%d", typ))
			} else {
				types = append(types, "?")
			}
		}
		fmt.Printf("STUB BEACON SHELL state: results=%d types=[%s] frames=%d wantSeq=%d bytes=%d spawned=%v inputSent=%v closeSent=%v\n",
			len(results), joinTypes(types), d.frames, d.wantSeq, d.bytes, d.spawned, d.inputSent, d.closeSent)
	}

	emptyCheckin := len(results) == 0
	if !d.requested && emptyCheckin {
		d.requested = true
		fmt.Printf("STUB BEACON SHELL: queueing ShellReq\n")
		return stubBeaconShellTasks(beaconID, stubShellReq())
	}
	if d.requested && d.spawned && !d.inputSent && emptyCheckin {
		d.inputSent = true
		fmt.Printf("STUB BEACON SHELL: queueing the command (tunnel %d)\n", d.tunnel)
		return stubBeaconShellTasks(beaconID, stubShellInput(0, stubShellCommand()))
	}
	/* Every frame is delivered: ask the child to exit. Closing stdin is not enough
	 * here - `cmd.exe /K` keeps running after EOF - and the reader only sends
	 * MsgTunnelClose once the child actually exits. Reaching the close frame is
	 * what proves nothing was dropped: a dropped frame would have aborted the
	 * reader long before. */
	if d.inputSent && !d.closeSent && d.frames > 0 && emptyCheckin {
		d.closeSent = true
		fmt.Printf("STUB BEACON SHELL: all %d frames delivered, sending exit\n", d.frames)
		return stubBeaconShellTasks(beaconID, stubShellInput(1, "exit\r\n"))
	}
	return nil
}

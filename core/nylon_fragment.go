package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"time"

	"github.com/encodeous/nylon/polyamide"
	"github.com/encodeous/nylon/state"
	"github.com/encodeous/polyamide-wireguard-go/device"
)

const (
	NyFragProtoId              = 10
	nylonFragmentVersion       = 1
	nylonFragmentHeaderLen     = 13
	nylonFragmentReassemblyTTL = 30 * time.Second
)

type nylonFragmentKey struct {
	peer device.NoisePublicKey
	id   uint64
}

type nylonFragmentBuffer struct {
	total    int
	data     []byte
	seen     []uint64
	received int
	expires  time.Time
}

func (n *Nylon) acceptFragment(peer device.NoisePublicKey, payload []byte) ([]byte, bool, error) {
	if len(payload) <= nylonFragmentHeaderLen {
		return nil, false, errors.New("fragment payload too short")
	}
	if payload[0] != nylonFragmentVersion {
		return nil, false, fmt.Errorf("unsupported fragment version %d", payload[0])
	}

	packetID := binary.BigEndian.Uint64(payload[1:9])
	totalLen := int(binary.BigEndian.Uint16(payload[9:11]))
	offset := int(binary.BigEndian.Uint16(payload[11:13]))
	chunk := payload[nylonFragmentHeaderLen:]
	if totalLen <= 0 || totalLen > maxFrameSize {
		return nil, false, fmt.Errorf("invalid reassembled packet length %d", totalLen)
	}
	if offset < 0 || offset+len(chunk) > totalLen {
		return nil, false, fmt.Errorf("fragment range %d..%d exceeds total %d", offset, offset+len(chunk), totalLen)
	}

	now := time.Now()
	key := nylonFragmentKey{peer: peer, id: packetID}

	n.fragMu.Lock()
	defer n.fragMu.Unlock()

	buf := n.fragReassembly[key]
	// The existing one-second maintenance task expires the whole table. Only
	// inspect this entry on the packet path, preserving the 30-second deadline
	// even when the maintenance task has not run yet.
	if buf != nil && now.After(buf.expires) {
		delete(n.fragReassembly, key)
		buf = nil
	}
	if buf == nil {
		if n.fragReassembly == nil {
			n.fragReassembly = make(map[nylonFragmentKey]*nylonFragmentBuffer)
		}
		if len(n.fragReassembly) >= 512 {
			return nil, false, errors.New("fragment table full")
		}
		buf = &nylonFragmentBuffer{
			total:   totalLen,
			data:    make([]byte, totalLen),
			seen:    make([]uint64, (totalLen+63)/64),
			expires: now.Add(nylonFragmentReassemblyTTL),
		}
		n.fragReassembly[key] = buf
	} else if buf.total != totalLen {
		delete(n.fragReassembly, key)
		return nil, false, errors.New("fragment total length changed")
	}

	copy(buf.data[offset:], chunk)
	// Track exact byte coverage, including arbitrary overlapping fragments,
	// in 64-byte groups instead of visiting each byte individually.
	end := offset + len(chunk)
	firstWord, lastWord := offset/64, (end-1)/64
	for word := firstWord; word <= lastWord; word++ {
		mask := ^uint64(0)
		if word == firstWord {
			mask <<= uint(offset % 64)
		}
		if word == lastWord {
			mask &= ^uint64(0) >> uint(63-(end-1)%64)
		}
		buf.received += bits.OnesCount64(mask &^ buf.seen[word])
		buf.seen[word] |= mask
	}
	if buf.received != buf.total {
		return nil, false, nil
	}

	delete(n.fragReassembly, key)
	// Removing the entry transfers ownership to the caller; no other fragment
	// can mutate this allocation after the mutex is released.
	return buf.data, true, nil
}

func (n *Nylon) gcFragments(now time.Time) {
	n.fragMu.Lock()
	defer n.fragMu.Unlock()
	n.gcFragmentsLocked(now)
}

func (n *Nylon) gcFragmentsLocked(now time.Time) {
	for k, buf := range n.fragReassembly {
		if now.After(buf.expires) {
			delete(n.fragReassembly, k)
		}
	}
}

func maxPlaintextForTransportMTU(limit, paddingMTU int) int {
	for size := limit; size > 0; size-- {
		if device.MessageTransportSize+size+wireGuardPaddingSize(size, paddingMTU) <= limit {
			return size
		}
	}
	return 0
}

func wireGuardPaddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + device.PaddingMultiple - 1) & ^(device.PaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	paddedSize := ((lastUnit + device.PaddingMultiple - 1) & ^(device.PaddingMultiple - 1))
	if paddedSize > mtu {
		paddedSize = mtu
	}
	return paddedSize - lastUnit
}

const maxFrameSize = polyamide.LargeBufferSize - polyamide.Headroom - polyamide.Tailroom

func newEnvelope(version byte, size int) *polyamide.Buffer {
	b := polyamide.GetBuffer(size + 3)
	b.SetLen(size + 3)
	b.Packet()[0] = version << 4
	binary.BigEndian.PutUint16(b.Packet()[1:3], uint16(size))
	return b
}

// forward takes ownership and fragments independently for the outgoing link.
func (r *meshRouter) forward(b *polyamide.Buffer, to polyamide.Peer) error {
	cfg := &r.n.LocalCfg
	if cfg.FragmentMTU == 0 || to == nil || (len(cfg.FragmentPeers) > 0 && !slices.Contains(cfg.FragmentPeers, state.NodeId(to.ID()))) {
		return r.m2l.Add(polyamide.M2LPacket{Buffer: b, To: to})
	}
	limit := maxPlaintextForTransportMTU(cfg.FragmentMTU, cfg.EffectiveMTU())
	raw := b.Packet()
	if len(raw) <= limit {
		return r.m2l.Add(polyamide.M2LPacket{Buffer: b, To: to})
	}
	defer b.Release()
	chunk := limit - 3 - nylonFragmentHeaderLen
	if chunk <= 0 || len(raw) > maxFrameSize {
		return polyamide.ErrMessageTooLarge
	}
	id := r.n.fragSeq.Add(1)
	for off := 0; off < len(raw); off += chunk {
		part := raw[off:min(off+chunk, len(raw))]
		frag := newEnvelope(NyFragProtoId, nylonFragmentHeaderLen+len(part))
		p := frag.Packet()[3:]
		p[0] = nylonFragmentVersion
		binary.BigEndian.PutUint64(p[1:9], id)
		binary.BigEndian.PutUint16(p[9:11], uint16(len(raw)))
		binary.BigEndian.PutUint16(p[11:13], uint16(off))
		copy(p[13:], part)
		if err := r.m2l.Add(polyamide.M2LPacket{Buffer: frag, To: to}); err != nil {
			return err
		}
	}
	return nil
}

func (n *Nylon) reassemble(pkt *polyamide.Packet) bool {
	defer pkt.Buffer.Release()
	if pkt.From == nil || len(pkt.Bytes()) < 3 {
		return false
	}
	data, ok, _ := n.acceptFragment(device.NoisePublicKey(pkt.From.PublicKey()), pkt.Bytes()[3:])
	if !ok {
		return false
	}
	if len(data) >= 3 && data[0]>>4 == 9 && int(binary.BigEndian.Uint16(data[1:3])) == len(data)-3 {
		pkt.Buffer = polyamide.CopyBuffer(data)
		return true
	}
	ip, valid := polyamide.IPBytes(data)
	if !valid {
		return false
	}
	pkt.Buffer = polyamide.CopyBuffer(ip)
	return true
}

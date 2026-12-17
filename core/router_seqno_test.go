package core

import (
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/assert"
)

func TestRequestSeqnoDedupAcrossWraparound(t *testing.T) {
	n := &NylonRouter{}
	n.IO = make(map[state.NodeId]*IOPending)
	src := state.Source{NodeId: "s", Prefix: netip.MustParsePrefix("10.0.0.19/32")}
	flush := func() int {
		nio := n.GetNeighIO("b")
		sent := len(nio.SeqnoReq)
		clear(nio.SeqnoReq)
		return sent
	}

	// without wraparound a repeated request is deduplicated
	n.RequestSeqno("b", src, 100, 64)
	assert.Equal(t, 1, flush())
	n.RequestSeqno("b", src, 100, 64)
	assert.Equal(t, 0, flush())

	// 65535 then 0 so the second request is newer and goes out
	src = state.Source{NodeId: "s", Prefix: netip.MustParsePrefix("10.0.0.20/32")}
	n.RequestSeqno("b", src, 65535, 64)
	assert.Equal(t, 1, flush())
	n.RequestSeqno("b", src, 0, 64)
	assert.Equal(t, 1, flush())

	// repeating the request for 0 must be deduplicated
	for range 5 {
		n.RequestSeqno("b", src, 0, 64)
		assert.Equal(t, 0, flush(), "duplicate seqno request for 0 was not suppressed")
	}
}

func TestPendingControlBundleProgress(t *testing.T) {
	r := &NylonRouter{IO: make(map[state.NodeId]*IOPending)}
	p := netip.MustParsePrefix("2001:db8::1/128")
	src := state.Source{NodeId: "A", Prefix: p}
	r.RequestSeqno("B", src, 65535, 64)
	r.RequestSeqno("B", src, 0, 63)
	r.RequestSeqno("B", src, 1, 62)
	r.RequestSeqno("B", src, 65535, 64)
	r.SendRouteUpdate("B", state.PubRoute{Source: src})
	r.SendAckRetract("B", p)
	r.SendAckRetract("B", p)
	q := r.GetNeighIO("B")
	for i := 0; i < 3; i++ {
		bundle := q.nextBundle(1)
		if len(bundle.Packets) != 1 {
			t.Fatalf("step %d: expected one oversized message", i)
		}
		pkt := bundle.Packets[0]
		switch i {
		case 0:
			assert.Equal(t, uint32(1), pkt.GetSeqnoRequestOp().GetSeqno())
		case 1:
			assert.NotNil(t, pkt.GetRouteOp())
		case 2:
			want, _ := p.MarshalBinary()
			assert.Equal(t, want, pkt.GetAckRetractOp().GetPrefix())
		}
	}
	assert.Empty(t, q.nextBundle(1).Packets)
}

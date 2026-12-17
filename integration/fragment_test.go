//go:build integration

package integration

import (
	"bytes"
	"github.com/encodeous/nylon/state"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestPerHopFragmentation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHarness(t)
		a, b, c := "192.168.1.1:1234", "192.168.1.2:1234", "192.168.1.3:1234"
		h.AddNode("a", "10.0.0.1/32", a)
		h.AddNode("b", "10.0.0.2/32", b)
		h.AddNode("c", "10.0.0.3/32", c)
		h.Central.Graph = []string{"a, b", "b, c"}
		h.Connect(a, b)
		for _, l := range h.Connect(b, c) {
			l.maxPacketSize = 1050
		}
		for _, id := range []state.NodeId{"a", "b", "c"} {
			h.LocalCfg(id).MTU = 1500
			h.LocalCfg(id).FragmentMTU = 1200
		}
		h.LocalCfg("b").FragmentMTU = 900
		h.LocalCfg("b").FragmentPeers = []state.NodeId{"c"}
		payload := make([]byte, 1480)
		for i := range payload {
			payload[i] = byte(i*37 + 222)
		}
		got := NewSignal()
		h.OnDeliver(func(node state.NodeId, s, d netip.Addr, data []byte) bool {
			if node == "c" && s.String() == "10.0.0.1" && d.String() == "10.0.0.3" && bytes.Equal(data, payload) {
				got.Trigger()
			}
			return true
		})
		h.Start()
		h.SendEvery(100*time.Millisecond, "a", "10.0.0.1", "10.0.0.3", payload, 64)
		await(h, got, 30*time.Second, "fragmented packet")
	})
}

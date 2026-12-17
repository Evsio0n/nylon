//go:build integration

package integration

import (
	"bytes"
	"github.com/encodeous/nylon/state"
	"go.uber.org/goleak"
	"net/netip"
	"testing"
	"time"
)

func TestInProcessRouting(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh := &VirtualHarness{}
	vh.UntrackedRouting = true
	a1 := "192.168.1.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.1.2:1234"
	vh.NewNode("b", "10.0.0.2/32")
	c1 := "192.168.1.3:1234"
	vh.NewNode("c", "10.0.0.3/32")
	vh.Central.Graph = []string{
		"a, b",
		"b, c",
	}
	vh.Endpoints = map[string]state.NodeId{
		a1: "a",
		b1: "b",
		c1: "c",
	}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	vh.AddLink(b1, c1)
	vh.AddLink(c1, b1)

	errs := vh.Start()

	vn := vh.Net
	cc := make(chan bool, 100)

	vn.SelfHandler = func(node state.NodeId, src, dst netip.Addr, data []byte) bool {
		if node == "c" && src.String() == "10.0.0.1" && dst.String() == "10.0.0.3" && data[0] == 222 {
			cc <- true
		}
		return true
	}

	go func() {
		for {
			select {
			case <-vh.Context.Done():
				return
			case <-time.After(100 * time.Millisecond):
				vn.Send("a", "10.0.0.1", "10.0.0.3", []byte{222}, 64)
			}
		}
	}()

	select {
	case <-cc:
		t.Log("Got ping!")
	case <-time.After(10 * time.Second):
		t.Error("Timed out waiting for ping")
	case err := <-errs:
		t.Error(err)
	}
	vh.Stop()
}

func TestTTL(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh := &VirtualHarness{}
	vh.UntrackedRouting = true
	a1 := "192.168.1.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.1.2:1234"
	vh.NewNode("b", "10.0.0.2/32")
	c1 := "192.168.1.3:1234"
	vh.NewNode("c", "10.0.0.3/32")
	vh.Central.Graph = []string{
		"a, b",
		"b, c",
	}
	vh.Endpoints = map[string]state.NodeId{
		a1: "a",
		b1: "b",
		c1: "c",
	}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	vh.AddLink(b1, c1)
	vh.AddLink(c1, b1)

	errs := vh.Start()

	vn := vh.Net
	cc := make(chan bool, 100)

	vn.SelfHandler = func(node state.NodeId, src, dst netip.Addr, data []byte) bool {
		if src.String() == "10.0.0.1" && dst.String() == "10.0.0.3" && data[0] == 222 {
			if node == "c" {
				panic("c is not supposed to receive this packet")
			}
			cc <- true
		}
		return true
	}

	go func() {
		for {
			select {
			case <-vh.Context.Done():
				return
			case <-time.After(100 * time.Millisecond):
				vn.Send("a", "10.0.0.1", "10.0.0.3", []byte{222}, 1)
			}
		}
	}()

	select {
	case <-cc:
		t.Log("Got ping!")
	case <-time.After(10 * time.Second):
		t.Error("Timed out waiting for ping")
	case err := <-errs:
		t.Error(err)
	}
	vh.Stop()
}

func TestPerHopFragmentation(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh := &VirtualHarness{}
	vh.UntrackedRouting = true
	a1 := "192.168.1.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.1.2:1234"
	vh.NewNode("b", "10.0.0.2/32")
	c1 := "192.168.1.3:1234"
	vh.NewNode("c", "10.0.0.3/32")
	vh.Local[vh.IndexOf("b")].FragmentMTU = 900
	vh.Local[vh.IndexOf("b")].FragmentPeers = []state.NodeId{"a", "c"}
	vh.Local[vh.IndexOf("a")].MTU = 1500
	vh.Local[vh.IndexOf("a")].FragmentMTU = 1200
	vh.Local[vh.IndexOf("c")].MTU = 1500
	vh.Local[vh.IndexOf("c")].FragmentMTU = 1200
	vh.Central.Graph = []string{
		"a, b",
		"b, c",
	}
	vh.Endpoints = map[string]state.NodeId{
		a1: "a",
		b1: "b",
		c1: "c",
	}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	vh.AddLink(b1, c1).WithMaxPacketSize(1050)
	vh.AddLink(c1, b1).WithMaxPacketSize(1050)

	errs := vh.Start()

	vn := vh.Net
	defer vh.Stop()
	ready, delivered := make(chan struct{}, 1), make(chan struct{}, 1)
	probe := []byte{221, 1, 2, 3}
	payload := make([]byte, 1480)
	for i := range payload {
		payload[i] = byte(i*37 + 222)
	}
	vn.SelfHandler = func(node state.NodeId, src, dst netip.Addr, data []byte) bool {
		if node == "c" && src.String() == "10.0.0.1" && dst.String() == "10.0.0.3" {
			var signal chan struct{}
			switch {
			case bytes.Equal(data, probe):
				signal = ready
			case bytes.Equal(data, payload):
				signal = delivered
			}
			select {
			case signal <- struct{}{}:
			default:
			}
		}
		return true
	}
	// Establish reachability separately so handshake retries do not consume the fragmentation deadline.
	sendUntil := func(data []byte, received <-chan struct{}, timeout time.Duration, phase string) {
		t.Helper()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-received:
				return
			case <-timer.C:
				t.Fatalf("timed out waiting for %s", phase)
			case err := <-errs:
				t.Fatal(err)
			case <-tick.C:
				vn.Send("a", "10.0.0.1", "10.0.0.3", data, 64)
			}
		}
	}
	sendUntil(probe, ready, 30*time.Second, "small packet over a-b-c")
	sendUntil(payload, delivered, 10*time.Second, "fragmented packet")
}

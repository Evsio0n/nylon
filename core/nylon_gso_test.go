package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide"
	"github.com/encodeous/nylon/state"
	"github.com/encodeous/polyamide-wireguard-go/tun"
	"github.com/encodeous/polyamide-wireguard-go/tun/tuntest"
	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/require"
)

type gsoSequenceTUN struct {
	*testTUN
	calls int
	valid []byte
}

func (d *gsoSequenceTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	d.calls++
	switch d.calls {
	case 1:
		// NativeTun can return a valid prefix of a batch along with the error.
		sizes[0] = copy(bufs[0][offset:], d.valid)
		return 1, fmt.Errorf("batch: %w", tun.ErrInvalidGSO)
	case 102:
		sizes[0] = copy(bufs[0][offset:], d.valid)
		return 1, nil
	case 103:
		return 0, io.ErrUnexpectedEOF
	default:
		if d.calls > 103 {
			return d.testTUN.Read(bufs, sizes, offset)
		}
		return 0, tun.ErrInvalidGSO
	}
}

func TestTUNReaderIsolatesInvalidGSOButStopsOnIOError(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	var logs bytes.Buffer
	host := &gsoSequenceTUN{testTUN: &testTUN{closed: make(chan struct{})}, valid: tuntest.Ping(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"))}
	tr := &tunTransport{packets: make(chan []byte, 4)}
	n := &Nylon{Context: ctx, Cancel: cancel, Tun: host, Transports: []polyamide.Transport{tr}, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	table := new(bart.Table[RouteTableEntry])
	table.Insert(netip.MustParsePrefix("10.0.0.2/32"), RouteTableEntry{Nh: "remote"})
	n.router.Tables.Store(&ForwardingTables{Forward: table, Exit: new(bart.Table[RouteTableEntry]), Links: map[state.NodeId][]Link{"remote": {{Peer: &routingPeer{transport: tr, id: "remote"}}}}})
	n.startTUNReader()
	defer func() { cancel(context.Canceled); _ = host.Close(); n.tunWorkers.Wait() }()
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("real device error did not stop reader")
	}
	n.tunWorkers.Wait()
	require.ErrorIs(t, context.Cause(ctx), io.ErrUnexpectedEOF)
	require.Equal(t, 103, host.calls)
	require.Len(t, tr.packets, 2)
	require.Equal(t, host.valid, <-tr.packets)
	require.Equal(t, host.valid, <-tr.packets)
	require.Equal(t, 1, strings.Count(logs.String(), "dropped invalid TUN GSO frame"))
}

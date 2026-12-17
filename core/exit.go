package core

import (
	"errors"
	"fmt"
	"github.com/encodeous/nylon/polyamide"
	"github.com/encodeous/nylon/state"
	"net/netip"
)

const NyExitProtoId = 9

type exitPacket struct {
	hopLimit uint8
	exit     state.NodeId
	origin   state.NodeId
	inner    []byte
}

func parseExitPacket(payload []byte) (exitPacket, error) {

	if len(payload) < 3 {
		return exitPacket{}, errors.New("malformed exit packet")
	}
	exitLen := int(payload[1])
	originLen := int(payload[2])
	headerLen := 3 + exitLen + originLen
	if len(payload) <= headerLen {
		return exitPacket{}, errors.New("exit packet missing inner packet")
	}
	return exitPacket{
		hopLimit: payload[0],
		exit:     state.NodeId(string(payload[3 : 3+exitLen])),
		origin:   state.NodeId(string(payload[3+exitLen : headerLen])),
		inner:    payload[headerLen:],
	}, nil
}

func nodeOwnsExitSourceAddr(cfg *state.CentralCfg, node state.NodeId, addr netip.Addr) bool {
	n := cfg.TryGetNode(node)
	if n == nil {
		return false
	}
	for _, nodeAddr := range n.Addresses {
		if nodeAddr == addr {
			return true
		}
	}
	return false
}

// Published only by the routing loop. Packet workers never read the mutable route map.
type exitSnapshot struct {
	cfg   state.CentralCfg
	paths map[state.NodeId]state.SelRoute
}

func (n *Nylon) publishExitPaths() {
	if n.RouterState == nil {
		return
	}
	x := &exitSnapshot{cfg: n.CentralCfg, paths: make(map[state.NodeId]state.SelRoute)}
	for _, r := range n.RouterState.Routes {
		if r.Nh == n.LocalCfg.Id || r.Metric == state.INF {
			continue
		}
		prev, found := x.paths[r.NodeId]
		if !found || prev.Metric > r.Metric || (prev.Metric == r.Metric && r.Nh < prev.Nh) {
			x.paths[r.NodeId] = r
		}
	}
	n.exitPaths.Store(x)
}
func (x *exitSnapshot) next(t *ForwardingTables, id state.NodeId) polyamide.Peer {
	if x == nil || t == nil {
		return nil
	}
	path, ok := x.paths[id]
	if !ok {
		return nil
	}
	links := t.Links[path.Nh]
	if len(links) == 0 {
		return nil
	}
	return links[0].Peer
}
func (n *Nylon) startExit(p *polyamide.Packet) decision {
	t := n.router.Tables.Load()
	if t == nil || state.IsDefaultLocalExcludedAddr(p.Destination()) {
		return decision{}
	}
	if _, found := t.Forward.Lookup(p.Destination()); found {
		return decision{}
	}
	to := n.exitPaths.Load().next(t, n.ExitNode)
	if to == nil {
		return decision{}
	}
	exit, origin := n.ExitNode, n.LocalCfg.Id
	size := 3 + len(exit) + len(origin) + len(p.Bytes())
	if size+3 > maxFrameSize || len(exit) > 255 || len(origin) > 255 {
		return decision{}
	}
	if n.DBG_trace_tc {
		n.Trace.Submit(fmt.Sprintf("ExitEncap: %v -> %v, exit %s via %s\n", p.Source(), p.Destination(), exit, to.ID()))
	}
	b := newEnvelope(NyExitProtoId, size)
	raw := b.Packet()[3:]
	raw[0], raw[1], raw[2] = 64, byte(len(exit)), byte(len(origin))
	copy(raw[3:], exit)
	copy(raw[3+len(exit):], origin)
	copy(raw[3+len(exit)+len(origin):], p.Bytes())
	p.Buffer.Release()
	p.Buffer = b
	return decision{action: actionM2L, to: to}
}
func (n *Nylon) routeExit(p *polyamide.Packet) decision {
	if !p.Incoming() || len(p.Bytes()) < 6 {
		return decision{}
	}
	ep, err := parseExitPacket(p.Bytes()[3:])
	if err != nil || ep.hopLimit == 0 {
		return decision{}
	}
	x, t := n.exitPaths.Load(), n.router.Tables.Load()
	if ep.exit != n.LocalCfg.Id {
		to := x.next(t, ep.exit)
		if to == nil {
			return decision{}
		}
		if n.DBG_trace_tc {
			n.Trace.Submit(fmt.Sprintf("ExitTransit: origin %s exit %s via %s\n", ep.origin, ep.exit, to.ID()))
		}
		p.Bytes()[3]--
		return decision{action: actionM2L, to: to}
	}
	if !n.AdvertiseExitNode || n.NoTun {
		return decision{}
	}
	peer := x.next(t, ep.origin)
	if peer == nil || peer.PublicKey() != p.From.PublicKey() {
		return decision{}
	}
	ip, valid := polyamide.IPBytes(ep.inner)
	if !valid || len(ip) != len(ep.inner) {
		return decision{}
	}
	copy(p.Bytes(), ip)
	p.Buffer.SetLen(len(ip))
	if !nodeOwnsExitSourceAddr(&x.cfg, ep.origin, p.Source()) {
		return decision{}
	}
	if n.DBG_trace_tc {
		n.Trace.Submit(fmt.Sprintf("ExitDecap: origin %s %v -> %v\n", ep.origin, p.Source(), p.Destination()))
	}
	return decision{action: actionM2T}
}

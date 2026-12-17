package conn

import (
	"net"
	"net/netip"
	"testing"
)

func TestPooledIPAlternatingFamilies(t *testing.T) {
	ua := &net.UDPAddr{IP: make(net.IP, net.IPv6len)}
	for _, address := range []string{"2001:db8:1::1", "192.0.2.2", "2001:db8:2::abcd", "192.0.2.3", "2001:db8:3::4"} {
		want := netip.MustParseAddr(address)
		setPooledIP(ua, want)
		if got := ua.AddrPort().Addr(); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
}

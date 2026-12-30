//go:build linux

package tun

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInvalidGSOClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind uint8
		ip   []byte
	}{
		{"ipv4-with-tcpv6", unix.VIRTIO_NET_HDR_GSO_TCPV6, tcp4Packet(ip4PortA, ip4PortB, 0, 120, 1)[offset:]},
		{"ipv6-with-tcpv4", unix.VIRTIO_NET_HDR_GSO_TCPV4, tcp6Packet(ip6PortA, ip6PortB, 0, 120, 1)[offset:]},
		{"no-ip", unix.VIRTIO_NET_HDR_GSO_TCPV4, nil},
		{"unknown-offload", 255, []byte{0x45}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := virtioNetHdr{gsoType: tc.kind, gsoSize: 100, csumStart: 20, csumOffset: 16}
			buf := append(make([]byte, virtioNetHdrLen), tc.ip...)
			if err := h.encode(buf); err != nil {
				t.Fatal(err)
			}
			out := [][]byte{make([]byte, 256)}
			sizes := make([]int, 1)
			got, err := handleVirtioRead(buf, out, sizes, 0)
			if got != 0 || !errors.Is(err, ErrInvalidGSO) || sizes[0] != 0 {
				t.Fatalf("got n=%d err=%v", got, err)
			}
		})
	}
}

func TestNativeTunReadPreservesValidFramesAroundGSOMismatch(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(fds[0]), "test-gso")
	defer reader.Close()
	defer unix.Close(fds[1])
	dev := &NativeTun{tunFile: reader, errors: make(chan error), vnetHdr: true}
	first := udp4Packet(ip4PortA, ip4PortB, 16)
	bad := tcp4Packet(ip4PortA, ip4PortB, 0, 120, 1)
	last := udp4Packet(ip4PortB, ip4PortA, 32)
	if err := (&virtioNetHdr{gsoType: unix.VIRTIO_NET_HDR_GSO_TCPV6, gsoSize: 100}).encode(bad); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{first, bad, last} {
		if _, err = unix.Write(fds[1], p); err != nil {
			t.Fatal(err)
		}
	}
	bufs := [][]byte{make([]byte, 512), make([]byte, 512)}
	sizes := make([]int, 2)
	n, err := dev.Read(bufs, sizes, 0)
	if n != 1 || !errors.Is(err, ErrInvalidGSO) || !bytes.Equal(bufs[0][:sizes[0]], first[virtioNetHdrLen:]) {
		t.Fatalf("prefix n=%d err=%v", n, err)
	}
	n, err = dev.Read(bufs, sizes, 0)
	if n != 1 || err != nil || !bytes.Equal(bufs[0][:sizes[0]], last[virtioNetHdrLen:]) {
		t.Fatalf("next n=%d err=%v", n, err)
	}
}

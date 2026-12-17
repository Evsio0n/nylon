package core

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func (n *Nylon) policyMark() uint32 {
	if n.Fwmark != 0 {
		return n.Fwmark
	}
	if n.NoNetConfigure || n.NoTun {
		return 0
	}
	return uint32(n.Port)
}
func (n *Nylon) policyRule(family, op string) error {
	table := strconv.FormatUint(uint64(n.policyMark()), 10)
	return Exec(n.Log, "ip", family, "rule", op, "not", "fwmark", table, "table", table, "priority", "32764")
}
func (n *Nylon) initPolicy() error {
	if m := n.policyMark(); m == 0 || m >= 253 && m <= 255 {
		return fmt.Errorf("invalid or reserved route table %d", m)
	}
	for _, family := range []string{"-4", "-6"} {
		_ = n.policyRule(family, "del")
		if err := n.policyRule(family, "add"); err != nil {
			if family == "-6" {
				_ = n.policyRule("-4", "del")
			}
			return err
		}
	}
	n.AppliedSystem.policy = true
	if n.AdvertiseExitNode {
		for _, key := range []string{"net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"} {
			path := "/proc/sys/" + strings.ReplaceAll(strings.TrimSuffix(key, "=1"), ".", "/")
			if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) == "1" {
				continue
			}
			if err := Exec(n.Log, "sysctl", "-w", key); err != nil {
				return err
			}
		}
	}
	return nil
}
func (n *Nylon) cleanupPolicy() {
	for _, family := range []string{"-4", "-6"} {
		_ = n.policyRule(family, "del")
	}
	for addr := range n.AppliedSystem.nat {
		_ = n.natRule("-D", addr)
	}
	n.AppliedSystem.policy = false
}

// Only manage rules owned by this instance, scoped to explicit mesh addresses.
func (n *Nylon) natRule(op string, addr netip.Addr) error {
	return Exec(n.Log, "iptables", "-t", "nat", op, "POSTROUTING", "-s", addr.String()+"/32", "!", "-o", n.Interface, "-m", "comment", "--comment", "nylon-"+n.Interface, "-j", "MASQUERADE")
}
func (n *Nylon) syncNAT() error {
	if !n.AdvertiseExitNode || !n.AppliedSystem.policy {
		return nil
	}
	want := map[netip.Addr]bool{}
	for _, router := range n.CentralCfg.Routers {
		for _, a := range router.Addresses {
			if a.Is4() {
				want[a] = true
			}
		}
	}
	if n.AppliedSystem.nat == nil {
		n.AppliedSystem.nat = map[netip.Addr]bool{}
	}
	var result error
	for addr := range n.AppliedSystem.nat {
		if !want[addr] {
			if err := n.natRule("-D", addr); err != nil {
				result = errors.Join(result, err)
				continue
			}
			delete(n.AppliedSystem.nat, addr)
		}
	}
	for addr := range want {
		if !n.AppliedSystem.nat[addr] {
			if n.natRule("-C", addr) != nil {
				if err := n.natRule("-A", addr); err != nil {
					result = errors.Join(result, err)
					continue
				}
			}
			n.AppliedSystem.nat[addr] = true
		}
	}
	return result
}

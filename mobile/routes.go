package mobile

import (
	"context"
	"encoding/json"
	"go4.org/netipx"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/state"
)

type MobileTunnelRoutes struct {
	IncludedRoutes []string `json:"included_routes"`
	ExcludedRoutes []string `json:"excluded_routes"`
	IPv6Enabled    bool     `json:"ipv6_enabled"`
	ExitNode       string   `json:"exit_node,omitempty"`
}

// GetTunnelRoutes returns NetworkExtension-ready IPv4 route policy for iOS.
func (n *NylonMobile) GetTunnelRoutes() string {
	return marshalTunnelRoutes(query(n, MobileTunnelRoutes{}, BuildTunnelRoutes))
}
func marshalTunnelRoutes(routes MobileTunnelRoutes) string {
	data, _ := json.Marshal(routes)
	return string(data)
}

func BuildTunnelRoutes(s *core.Nylon) MobileTunnelRoutes {
	if s == nil {
		return MobileTunnelRoutes{}
	}

	included := make([]netip.Prefix, 0)
	if s.ExitNode != "" {
		included = append(included, netip.MustParsePrefix("0.0.0.0/0"))
	} else if s.RouterState != nil {
		included = append(included, s.ComputeSysRouteTable()...)
	}

	excluded := buildIPv4Excludes(&s.ConfigState)
	return MobileTunnelRoutes{
		IncludedRoutes: prefixStrings(filterIPv4Prefixes(included)),
		ExcludedRoutes: prefixStrings(excluded),
		IPv6Enabled:    false,
		ExitNode:       string(s.ExitNode),
	}
}

func buildIPv4Excludes(env *state.ConfigState) []netip.Prefix {
	excluded := make([]netip.Prefix, 0)
	defaultExcludes := append([]netip.Prefix{}, env.CentralCfg.ExcludeIPs...)
	defaultExcludes = append(defaultExcludes, state.DefaultLocalIPv4Excludes()...)
	var set netipx.IPSetBuilder
	set.AddSet(state.MakeSet(defaultExcludes))
	set.RemoveSet(state.MakeSet(env.LocalCfg.UnexcludeIPs))
	res, _ := set.IPSet()
	defaultExcludes = res.Prefixes()
	excluded = append(excluded, defaultExcludes...)
	excluded = append(excluded, env.LocalCfg.ExcludeIPs...)
	excluded = append(excluded,
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	)

	for _, router := range env.CentralCfg.Routers {
		for _, endpoint := range router.Endpoints {
			excluded = append(excluded, resolveEndpointIPv4(endpoint)...)
		}
	}

	if env.LocalCfg.Dist != nil {
		excluded = append(excluded, resolveURLHostIPv4(env.LocalCfg.Dist.Url)...)
	}

	for _, resolver := range env.LocalCfg.DnsResolvers {
		if addrPort, err := netip.ParseAddrPort(resolver); err == nil {
			excluded = append(excluded, addrToIPv4Prefix(addrPort.Addr())...)
		}
	}

	return filterIPv4Prefixes(state.MakeSet(excluded).Prefixes())
}

func resolveEndpointIPv4(endpoint string) []netip.Prefix {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil
	}
	return resolveHostIPv4(host)
}

func resolveURLHostIPv4(rawURL string) []netip.Prefix {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	return resolveHostIPv4(parsed.Hostname())
}

func resolveHostIPv4(host string) []netip.Prefix {
	if host == "" {
		return nil
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return addrToIPv4Prefix(addr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil
	}

	prefixes := make([]netip.Prefix, 0, len(ips))
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		if err == nil {
			prefixes = append(prefixes, addrToIPv4Prefix(addr)...)
		}
	}
	return prefixes
}

func addrToIPv4Prefix(addr netip.Addr) []netip.Prefix {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.Is4() {
		return nil
	}
	return []netip.Prefix{netip.PrefixFrom(addr, 32)}
}

func filterIPv4Prefixes(prefixes []netip.Prefix) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.IsValid() && prefix.Addr().Unmap().Is4() {
			result = append(result, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()))
		}
	}
	return result
}

func prefixStrings(prefixes []netip.Prefix) []string {
	seen := make(map[string]struct{}, len(prefixes))
	result := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		value := prefix.String()
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"runtime"

	"strings"
	"sync"
	"time"

	"github.com/encodeous/nylon/core"

	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

// NylonMobile is the gomobile-facing wrapper for the nylon mesh VPN engine.
// It manages the lifecycle of the nylon engine and provides status query methods.
//
// Usage from Swift:
//
//	let nylon = NylonmobileNewNylonMobile()
//	nylon.start(centralYAML, nodeYAML, tunFd)
//	nylon.stop()
type NylonMobile struct {
	mu      sync.Mutex
	running bool
	state   *core.Nylon
}

type trafficStats struct {
	TxBytes uint64 `json:"tx_bytes"`
	RxBytes uint64 `json:"rx_bytes"`
}

// NewNylonMobile creates a new NylonMobile instance.
func NewNylonMobile() *NylonMobile {
	return &NylonMobile{}
}

func parseLogLevel(value string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Start launches the nylon engine in a background goroutine.
// centralYAML and nodeYAML are raw YAML config strings matching the
// state.CentralCfg and state.LocalCfg formats.
// tunFd is the file descriptor from NEPacketTunnelProvider (0 to create TUN internally).
// Returns when initialisation completes or on init error.
func (n *NylonMobile) Start(centralYAML, nodeYAML string, tunFd int32) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.running {
		return errors.New("nylon is already running")
	}
	var localCfg state.LocalCfg
	if err := yaml.Unmarshal([]byte(nodeYAML), &localCfg); err != nil {
		return fmt.Errorf("failed to parse node config: %w", err)
	}

	var centralCfg state.CentralCfg
	if strings.TrimSpace(centralYAML) == "" {
		if localCfg.Dist == nil {
			return errors.New("central config is empty and node config has no dist config")
		}
		cfg, err := core.FetchConfig(localCfg.Dist.Url, localCfg.Dist.Key, state.DefaultRouterTunables().MaxConfigSize)
		if err != nil {
			return fmt.Errorf("failed to fetch central config from distribution: %w", err)
		}
		centralCfg = *cfg
	} else if err := yaml.Unmarshal([]byte(centralYAML), &centralCfg); err != nil {
		return fmt.Errorf("failed to parse central config: %w", err)
	}

	state.ExpandCentralConfig(&centralCfg)
	if err := state.CentralConfigValidator(&centralCfg); err != nil {
		return fmt.Errorf("invalid central config: %w", err)
	}
	if err := state.NodeConfigValidator(&centralCfg, &localCfg); err != nil {
		return fmt.Errorf("invalid node config: %w", err)
	}

	// Critical for iOS: prevent exec.Command calls for ifconfig/route
	localCfg.NoNetConfigure = true
	if localCfg.InterfaceName == "" {
		if runtime.GOOS == "ios" || runtime.GOOS == "darwin" {
			localCfg.InterfaceName = "utun"
		} else {
			localCfg.InterfaceName = "nylon"
		}
	}

	// Inject TUN device via AuxConfig if fd is provided
	aux := map[string]any{"isMobile": true}
	if tunFd > 0 {
		// iOS owns NetworkExtension utun configuration. Passing mtu=0 avoids
		// SIOCSIFMTU, which is rejected for provider-managed utun interfaces.
		tdev, err := mobileTun(tunFd)
		if err != nil {
			return err
		}
		aux["tunDevice"] = tdev
	}
	st, err := core.NewNylon(centralCfg, localCfg, parseLogLevel(localCfg.LogLevel), "", aux, state.NylonOptions{ControlPlaneEnabled: true}, nil)
	if err != nil {
		return err
	}
	n.state = st
	n.running = true
	done := make(chan error, 1)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				done <- fmt.Errorf("nylon engine panic: %v", v)
			}
			_ = st.Cleanup()
			n.mu.Lock()
			if n.state == st {
				n.running = false
				n.state = nil
			}
			n.mu.Unlock()
		}()
		done <- st.Start()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ready := make(chan struct{})
	st.Dispatch(func() error { close(ready); return nil })
	select {
	case <-ready:
		return nil
	case err := <-done:
		if err == nil {
			return errors.New("nylon stopped before startup")
		}
		return err
	case <-ctx.Done():
		st.Stop()
		return ctx.Err()
	}
}

func (n *NylonMobile) Stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != nil {
		n.state.Stop()
	}
}
func (n *NylonMobile) IsRunning() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.running && n.state.Context.Err() == nil
}
func query[T any](n *NylonMobile, fallback T, read func(*core.Nylon) T) T {
	n.mu.Lock()
	st := n.state
	n.mu.Unlock()
	if st == nil || st.Context.Err() != nil {
		return fallback
	}
	ctx, cancel := context.WithTimeout(st.Context, 5*time.Second)
	defer cancel()
	v, err := core.NewDispatchFuture(st, func() (T, error) { return read(st), nil }).Await(ctx)
	if err != nil {
		return fallback
	}
	return v
}
func encoded(v any) string { data, _ := json.Marshal(v); return string(data) }
func (n *NylonMobile) GetSystemRoutes() string {
	return encoded(query(n, []string{}, func(s *core.Nylon) []string { return prefixStrings(s.ComputeSysRouteTable()) }))
}
func (n *NylonMobile) GetSelfAddresses() string {
	return encoded(query(n, []string{}, func(s *core.Nylon) []string {
		out := []string{}
		if self := s.TryGetNode(s.LocalCfg.Id); self != nil {
			seen := map[string]bool{}
			for _, p := range self.Prefixes {
				a := p.GetPrefix().Addr()
				if a.IsValid() && !seen[a.String()] {
					seen[a.String()] = true
					out = append(out, a.String())
				}
			}
			for _, a := range self.Addresses {
				if !seen[a.String()] {
					out = append(out, a.String())
				}
			}
		}
		return out
	}))
}
func (n *NylonMobile) GetTrafficStats() string {
	return encoded(query(n, trafficStats{}, func(s *core.Nylon) trafficStats {
		var v trafficStats
		for _, t := range s.Transports {
			for _, p := range t.Peers() {
				v.TxBytes += p.TxBytes
				v.RxBytes += p.RxBytes
			}
		}
		return v
	}))
}

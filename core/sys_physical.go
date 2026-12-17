//go:build !integration

package core

import (
	"fmt"
	"net"
	"runtime"

	"github.com/encodeous/nylon/ipc"
	"github.com/encodeous/nylon/polyamide"

	"github.com/encodeous/polyamide-wireguard-go/tun"
)

func newDefaultRuntime(n *Nylon) (Runtime, error) {
	name := n.InterfaceName
	if runtime.GOOS == "darwin" && !n.NoTun {
		name = "utun"
	}
	var tunDev tun.Device
	var err error
	if injected, ok := n.AuxConfig["tunDevice"].(tun.Device); ok {
		tunDev = injected
	} else if n.NoTun {
		tunDev = tun.NewDummyDevice(name)
	} else {
		tunDev, err = tun.CreateTUN(name, n.LocalCfg.EffectiveMTU())
		if err != nil {
			return Runtime{}, fmt.Errorf("failed to create TUN: %w. Check if an interface with the name %s exists already", err, name)
		}
	}
	transport, err := NewWireGuardTransport(n, nil)
	if err != nil {
		tunDev.Close()
		return Runtime{}, err
	}
	actual, err := tunDev.Name()
	var listener net.Listener
	if err == nil && n.AuxConfig["isMobile"] != true {
		// named after nylon's interface, not the OS's (utunN on macOS), so `nylon -i <name>` finds it
		listener, err = ipc.Listen(n.InterfaceName)
	}
	if err != nil {
		tunDev.Close()
		transport.Close()
		return Runtime{}, err
	}
	if listener != nil {
		n.ipc = &ipcServer{listener: listener}
	}
	if n.NoTun {
		n.Log.Info("Created userspace-only WireGuard device", "name", actual)
	} else {
		n.Log.Info("Created WireGuard interface", "name", actual)
	}
	return Runtime{Transports: []polyamide.Transport{transport}, TUN: tunDev}, nil
}

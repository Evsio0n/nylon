//go:build darwin || linux

package mobile

import (
	"github.com/encodeous/polyamide-wireguard-go/tun"
	"os"
)

func mobileTun(fd int32) (tun.Device, error) {
	return tun.CreateTUNFromFile(os.NewFile(uintptr(fd), ""), 0)
}

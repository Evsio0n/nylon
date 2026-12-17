//go:build !darwin && !linux

package mobile

import (
	"errors"
	"github.com/encodeous/polyamide-wireguard-go/tun"
)

func mobileTun(fd int32) (tun.Device, error) {
	return nil, errors.New("TUN file descriptors unsupported on this platform")
}

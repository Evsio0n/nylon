package tun

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidGSO marks a consumed frame whose segmentation metadata is
	// inconsistent. It is safe to discard this frame and read the next one.
	// Device I/O errors and batch/buffer sizing use separate error paths.
	ErrInvalidGSO = errors.New("invalid TUN GSO metadata")

	// ErrTooManySegments is returned by Device.Read() when segmentation
	// overflows the length of supplied buffers. This error should not cause
	// reads to cease.
	ErrTooManySegments = errors.New("too many segments")
)

// BufferTooSmallError reports a packet that was dropped because it did not fit
// its read buffer. Need is the space it needed after the read offset, so the
// caller can grow its buffers for later packets. Reads continue normally.
type BufferTooSmallError struct {
	Need int
}

func (e *BufferTooSmallError) Error() string {
	return fmt.Sprintf("dropped a packet that needs %d bytes of read buffer", e.Need)
}

// NeededBufferSize returns Need.
func (e *BufferTooSmallError) NeededBufferSize() int { return e.Need }

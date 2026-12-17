//go:build !linux

package core

func (n *Nylon) policyMark() uint32 { return 0 }
func (n *Nylon) initPolicy() error  { return nil }
func (n *Nylon) cleanupPolicy()     {}
func (n *Nylon) syncNAT() error     { return nil }

package state

import (
	"fmt"

	"github.com/goccy/go-yaml"
)

// ParseLocalConfig accepts a legacy bootstrap source only with a verification key.
func ParseLocalConfig(data []byte) (*LocalCfg, error) {
	var fields map[string]any
	if err := yaml.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	var cfg LocalCfg
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if _, ok := fields["dist"]; ok && (cfg.Dist == nil || cfg.Dist.Url == "" || cfg.Dist.Key == (NyPublicKey{})) {
		return nil, fmt.Errorf("legacy dist requires both url and key")
	}
	return &cfg, nil
}

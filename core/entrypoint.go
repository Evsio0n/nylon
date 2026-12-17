package core

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"runtime/trace"

	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

func setupDebugging(opts state.NylonOptions) {
	if opts.DBG_trace {
		f, err := os.Create("trace.out")
		if err != nil {
			log.Fatal(err)
		}
		err = trace.Start(f)
		defer trace.Stop()
		if err != nil {
			return
		}
		log.Println("Started tracing")
	}
	if opts.DBG_debug {
		go func() {
			log.Println(http.ListenAndServe("0.0.0.0:6060", nil))
		}()
	}
}

func readCentralConfig(centralPath string) (*state.CentralCfg, error) {
	var centralCfg state.CentralCfg

	file, err := os.ReadFile(centralPath)
	if err != nil {
		return nil, err
	}
	if err = yaml.Unmarshal(file, &centralCfg); err != nil {
		return nil, err
	}
	return &centralCfg, nil
}

func readNodeConfig(nodePath string) (*state.LocalCfg, error) {
	file, err := os.ReadFile(nodePath)
	if err != nil {
		return nil, err
	}
	return state.ParseLocalConfig(file)
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "Error: %s: %v\n", msg, err)
	os.Exit(1)
}

// Bootstrap provides startup logic in a real environment
func Bootstrap(centralPath, nodePath, logPath string, verbose bool, opts state.NylonOptions, overrides ...func(*state.LocalCfg)) {
	setupDebugging(opts)
	opts.ControlPlaneEnabled = true
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}

	nodeCfg, err := readNodeConfig(nodePath)
	if err != nil {
		fatal("failed to read node config", err)
	}
	for _, override := range overrides {
		override(nodeCfg)
	}
	centralCfg, err := readCentralConfig(centralPath)
	if errors.Is(err, os.ErrNotExist) && nodeCfg.Dist != nil {
		centralCfg, err = FetchConfig(nodeCfg.Dist.Url, nodeCfg.Dist.Key, state.DefaultRouterTunables().MaxConfigSize)
		if err == nil {
			data, marshalErr := yaml.Marshal(centralCfg)
			if marshalErr != nil {
				fatal("marshal bootstrap config", marshalErr)
			}
			f, createErr := os.OpenFile(centralPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if createErr != nil {
				fatal("create central config", createErr)
			}
			_, err = f.Write(data)
			err = errors.Join(err, f.Close())
		}
	}
	if err != nil {
		fatal("failed to read central config", err)
	}
	if !verbose && nodeCfg.LogLevel != "" {
		_ = level.UnmarshalText([]byte(nodeCfg.LogLevel))
	}
	if logPath != "" {
		nodeCfg.LogPath = logPath
	}

	state.ExpandCentralConfig(centralCfg)
	if err = state.CentralConfigValidator(centralCfg); err != nil {
		fatal("invalid central config", err)
	}
	if err = state.NodeConfigValidator(centralCfg, nodeCfg); err != nil {
		fatal("invalid node config", err)
	}
	n, err := NewNylon(*centralCfg, *nodeCfg, level, centralPath, nil, opts, nil)
	if err != nil {
		fatal("failed to initialize nylon", err)
	}
	if err = n.Start(); err != nil {
		fatal("nylon exited with error", err)
	}
}

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

type config struct {
	Listen string
	Routes map[string]string
	Log    struct{ Level string }
}

func loadConfig(path string) (*config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	var cfg config
	if err := d.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, errors.New("expected one YAML document")
	}
	if cfg.Listen == "" || len(cfg.Routes) == 0 {
		return nil, errors.New("listen and routes are required")
	}
	if cfg.Log.Level != "" && cfg.Log.Level != "info" && cfg.Log.Level != "debug" {
		return nil, errors.New("log.level must be info or debug")
	}
	routes := make(map[string]string)
	for key, target := range cfg.Routes {
		name := strings.ToLower(key)
		if name == "" || net.ParseIP(name) != nil || strings.ContainsAny(name, " *:/") || routes[name] != "" {
			return nil, fmt.Errorf("invalid or duplicate route %q", name)
		}
		host, port, err := net.SplitHostPort(target)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || portErr != nil || n == 0 {
			return nil, fmt.Errorf("invalid target %q", target)
		}
		routes[name] = target
	}
	cfg.Routes = routes
	return &cfg, nil
}

func (s *server) apply(cfg *config) {
	s.cfg.Store(cfg)
	level := slog.LevelInfo
	if cfg.Log.Level == "debug" {
		level = slog.LevelDebug
	}
	s.level.Set(level)
	slog.Info("configuration loaded", "listen", cfg.Listen, "routes", len(cfg.Routes), "level", level)
}

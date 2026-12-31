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

type listenerConfig struct {
	Listen   string
	Routes   map[string]string
	suffixes map[string]string
}

type config struct {
	RDP *listenerConfig
	SMB *listenerConfig
	Log struct{ Level string }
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
		return nil, fmt.Errorf("expected listen and routes under rdp or smb: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, errors.New("expected one YAML document")
	}
	if cfg.RDP == nil && cfg.SMB == nil {
		return nil, errors.New("configure at least one of rdp or smb")
	}
	if cfg.RDP != nil {
		if err := cfg.RDP.validate(); err != nil {
			return nil, fmt.Errorf("rdp: %w", err)
		}
	}
	if cfg.SMB != nil {
		if err := cfg.SMB.validate(); err != nil {
			return nil, fmt.Errorf("smb: %w", err)
		}
	}
	if cfg.Log.Level != "" && cfg.Log.Level != "info" && cfg.Log.Level != "debug" {
		return nil, errors.New("log.level must be info or debug")
	}
	return &cfg, nil
}

func (cfg *listenerConfig) validate() error {
	if cfg.Listen == "" || len(cfg.Routes) == 0 {
		return errors.New("listen and routes are required")
	}
	routes := make(map[string]string)
	suffixes := make(map[string]string)
	for key, target := range cfg.Routes {
		name, wildcard := strings.CutPrefix(strings.ToLower(key), "*.")
		table := routes
		if wildcard {
			table = suffixes
		}
		if !validRouteName(name) || table[name] != "" {
			return fmt.Errorf("invalid or duplicate route %q", name)
		}
		host, port, err := net.SplitHostPort(target)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || portErr != nil || n == 0 {
			return fmt.Errorf("invalid target %q", target)
		}
		table[name] = target
	}
	cfg.Routes = routes
	cfg.suffixes = suffixes
	return nil
}

func validRouteName(name string) bool {
	return name != "" && len(name) <= 253 && name[0] != '.' && name[len(name)-1] != '.' &&
		!strings.Contains(name, "..") && !strings.ContainsAny(name, " *:/\\\t\r\n") && net.ParseIP(name) == nil
}

// SNI and NetName are already lowercased. A wildcard includes the base
// name itself. Removing one label at a time gives the longest suffix priority.
func (cfg *listenerConfig) lookup(name string) (string, bool) {
	if target, ok := cfg.Routes[name]; ok {
		return target, true
	}
	if len(cfg.suffixes) == 0 || !validRouteName(name) {
		return "", false
	}
	for {
		if target, ok := cfg.suffixes[name]; ok {
			return target, true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return "", false
		}
		name = rest
	}
}

func (cfg *listenerConfig) address() string {
	if cfg == nil {
		return ""
	}
	return cfg.Listen
}

func (s *server) reload(path string) error {
	next, err := loadConfig(path)
	if err != nil {
		return err
	}
	current := s.cfg.Load()
	if current.RDP.address() != next.RDP.address() || current.SMB.address() != next.SMB.address() {
		return errors.New("changing protocols or listen addresses requires restart")
	}
	s.apply(next)
	return nil
}

func (s *server) apply(cfg *config) {
	s.cfg.Store(cfg)
	level := slog.LevelInfo
	if cfg.Log.Level == "debug" {
		level = slog.LevelDebug
	}
	s.level.Set(level)
	slog.Info("configuration loaded", "rdp", cfg.RDP.address(), "smb", cfg.SMB.address(), "level", level)
}

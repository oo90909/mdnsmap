package model

import "net"

// Host represents a discovered host with all its services.
type Host struct {
	IP           string    `json:"ip" yaml:"ip"`
	Hostname     string    `json:"hostname,omitempty" yaml:"hostname,omitempty"`
	IPv6         string    `json:"ipv6,omitempty" yaml:"ipv6,omitempty"`
	Vendor       string    `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	DeviceType   string    `json:"device_type,omitempty" yaml:"device_type,omitempty"`
	Model        string    `json:"model,omitempty" yaml:"model,omitempty"`
	DisplayModel string    `json:"display_model,omitempty" yaml:"display_model,omitempty"`
	Firmware     string    `json:"firmware,omitempty" yaml:"firmware,omitempty"`
	Build        string    `json:"build,omitempty" yaml:"build,omitempty"`
	OS           string    `json:"os,omitempty" yaml:"os,omitempty"`
	Services     []Service `json:"services" yaml:"services"`
}

// Service represents a discovered service on a host.
type Service struct {
	Port         int               `json:"port" yaml:"port"`
	Proto        string            `json:"proto" yaml:"proto"`
	Service      string            `json:"service" yaml:"service"`
	Product      string            `json:"product,omitempty" yaml:"product,omitempty"`
	Version      string            `json:"version,omitempty" yaml:"version,omitempty"`
	Banner       string            `json:"banner,omitempty" yaml:"banner,omitempty"`
	Path         string            `json:"path,omitempty" yaml:"path,omitempty"`
	Vendor       string            `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Model        string            `json:"model,omitempty" yaml:"model,omitempty"`
	DisplayModel string            `json:"display_model,omitempty" yaml:"display_model,omitempty"`
	Firmware     string            `json:"firmware,omitempty" yaml:"firmware,omitempty"`
	Build        string            `json:"build,omitempty" yaml:"build,omitempty"`
	TXT          map[string]string `json:"txt,omitempty" yaml:"txt,omitempty"`
	Extra        map[string]string `json:"extra,omitempty" yaml:"extra,omitempty"`
}

// MDNSEntry represents a raw mDNS discovery result.
type MDNSEntry struct {
	IP       net.IP
	IPv6     net.IP
	Hostname string
	Port     int
	Service  string
	TXT      map[string]string
}

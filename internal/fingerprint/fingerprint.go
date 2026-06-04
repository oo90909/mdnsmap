package fingerprint

import (
	"strings"

	"github.com/mdnsmap/mdnsmap/pkg/model"
)

// Rule defines a fingerprint matching rule.
type Rule struct {
	Service    string
	MatchField string
	MatchValue string
	Vendor     string
	Product    string
	DeviceType string
	Model      string
}

var rules = []Rule{
	// QNAP
	{Service: "qdiscover", MatchField: "vendor", MatchValue: "", Vendor: "QNAP", DeviceType: "NAS"},
	{Service: "http", MatchField: "product", MatchValue: "QNAP QTS", Vendor: "QNAP", Product: "QTS", DeviceType: "NAS"},

	// Synology
	{Service: "http", MatchField: "product", MatchValue: "Synology DSM", Vendor: "Synology", Product: "DSM", DeviceType: "NAS"},

	// Apple
	{Service: "device-info", MatchField: "", MatchValue: "", Vendor: "Apple", DeviceType: "Computer"},
	{Service: "afpovertcp", MatchField: "", MatchValue: "", Vendor: "Apple", DeviceType: "Computer"},
	{Service: "airplay", MatchField: "", MatchValue: "", Vendor: "Apple", DeviceType: "Media Device"},

	// TrueNAS
	{Service: "http", MatchField: "product", MatchValue: "TrueNAS", Vendor: "iXsystems", Product: "TrueNAS", DeviceType: "NAS"},

	// Network devices
	{Service: "http", MatchField: "product", MatchValue: "OpenWRT", Vendor: "OpenWRT", DeviceType: "Router"},
	{Service: "http", MatchField: "product", MatchValue: "MikroTik RouterOS", Vendor: "MikroTik", DeviceType: "Router"},
	{Service: "http", MatchField: "product", MatchValue: "Ubiquiti UniFi", Vendor: "Ubiquiti", DeviceType: "Network"},
	{Service: "http", MatchField: "product", MatchValue: "pfSense", Vendor: "Netgate", Product: "pfSense", DeviceType: "Firewall"},
}

// Identify applies fingerprint rules to a host and enriches it.
func Identify(host *model.Host) {
	for _, svc := range host.Services {
		// QNAP qdiscover detection
		if svc.Service == "qdiscover" {
			host.Vendor = "QNAP"
			host.DeviceType = "NAS"
			if svc.Model != "" {
				host.Model = svc.Model
			}
			if svc.DisplayModel != "" {
				host.DisplayModel = svc.DisplayModel
			}
			if svc.Firmware != "" {
				host.Firmware = svc.Firmware
			}
			if svc.Build != "" {
				host.Build = svc.Build
			}
			continue
		}

		// device-info detection (Apple)
		if svc.Service == "device-info" {
			if host.Vendor == "" {
				host.Vendor = "Apple"
				host.DeviceType = "Computer"
			}
			if svc.TXT != nil {
				if model, ok := svc.TXT["model"]; ok {
					host.Model = model
				}
			}
			continue
		}

		// Apply rule-based matching
		for _, rule := range rules {
			if !strings.Contains(svc.Service, rule.Service) {
				continue
			}
			if rule.MatchField != "" && rule.MatchValue != "" {
				var fieldVal string
				switch rule.MatchField {
				case "product":
					fieldVal = svc.Product
				case "vendor":
					fieldVal = svc.Vendor
				case "banner":
					fieldVal = svc.Banner
				}
				if !strings.Contains(strings.ToLower(fieldVal), strings.ToLower(rule.MatchValue)) {
					continue
				}
			}
			// Apply match
			if host.Vendor == "" && rule.Vendor != "" {
				host.Vendor = rule.Vendor
			}
			if host.DeviceType == "" && rule.DeviceType != "" {
				host.DeviceType = rule.DeviceType
			}
		}

		// SSH-based OS detection
		if svc.Service == "ssh" && svc.Product != "" {
			if host.OS == "" {
				if strings.Contains(svc.Banner, "Ubuntu") {
					host.OS = "Ubuntu Linux"
				} else if strings.Contains(svc.Banner, "Debian") {
					host.OS = "Debian Linux"
				} else if strings.Contains(strings.ToLower(svc.Product), "openssh") {
					host.OS = "Linux/Unix"
				}
			}
		}

		// SMB-based detection
		if svc.Service == "smb" {
			if svc.TXT != nil {
				if v, ok := svc.TXT["smb_version"]; ok {
					if strings.Contains(v, "SMB") && host.OS == "" {
						host.OS = "Windows/Samba"
					}
				}
			}
		}
	}

	// Default device type
	if host.DeviceType == "" && host.Vendor != "" {
		host.DeviceType = "Unknown"
	}
}

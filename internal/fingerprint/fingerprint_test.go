package fingerprint

import (
	"testing"

	"github.com/mdnsmap/mdnsmap/pkg/model"
)

func TestIdentify_QNAP(t *testing.T) {
	host := &model.Host{
		IP: "192.168.1.100",
		Services: []model.Service{
			{
				Port:    5000,
				Proto:   "tcp",
				Service: "qdiscover",
				Model:   "TS-X64",
				DisplayModel: "TS-464C",
				Firmware: "5.2.9",
				Build:    "20260214",
				TXT: map[string]string{
					"model":      "TS-X64",
					"displayModel": "TS-464C",
					"fwVer":      "5.2.9",
					"fwBuildNum": "20260214",
				},
			},
		},
	}

	Identify(host)

	if host.Vendor != "QNAP" {
		t.Errorf("Vendor = %q, want QNAP", host.Vendor)
	}
	if host.DeviceType != "NAS" {
		t.Errorf("DeviceType = %q, want NAS", host.DeviceType)
	}
	if host.Model != "TS-X64" {
		t.Errorf("Model = %q, want TS-X64", host.Model)
	}
	if host.Firmware != "5.2.9" {
		t.Errorf("Firmware = %q, want 5.2.9", host.Firmware)
	}
}

func TestIdentify_Apple(t *testing.T) {
	host := &model.Host{
		IP: "192.168.1.50",
		Services: []model.Service{
			{
				Port:    0,
				Proto:   "tcp",
				Service: "device-info",
				TXT: map[string]string{
					"model": "Xserve",
				},
			},
		},
	}

	Identify(host)

	if host.Vendor != "Apple" {
		t.Errorf("Vendor = %q, want Apple", host.Vendor)
	}
	if host.Model != "Xserve" {
		t.Errorf("Model = %q, want Xserve", host.Model)
	}
}

func TestIdentify_SSH(t *testing.T) {
	host := &model.Host{
		IP: "10.0.0.5",
		Services: []model.Service{
			{
				Port:    22,
				Proto:   "tcp",
				Service: "ssh",
				Product: "OpenSSH",
				Version: "9.6",
				Banner:  "SSH-2.0-OpenSSH_9.6 Ubuntu-3ubuntu13",
			},
		},
	}

	Identify(host)

	if host.OS != "Ubuntu Linux" {
		t.Errorf("OS = %q, want Ubuntu Linux", host.OS)
	}
}

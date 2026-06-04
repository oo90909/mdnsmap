package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/mdnsmap/mdnsmap/pkg/model"
)

// JSON outputs hosts in JSON format.
func JSON(w io.Writer, hosts []model.Host) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(hosts)
}

// Text outputs hosts in human-readable format.
func Text(w io.Writer, hosts []model.Host) error {
	for i, h := range hosts {
		if i > 0 {
			fmt.Fprintln(w, "---")
			fmt.Fprintln(w)
		}

		fmt.Fprintln(w, "Host:")
		fmt.Fprintf(w, "  IP: %s\n", h.IP)
		if h.Hostname != "" {
			fmt.Fprintf(w, "  Hostname: %s\n", h.Hostname)
		}
		if h.IPv6 != "" {
			fmt.Fprintf(w, "  IPv6: %s\n", h.IPv6)
		}
		fmt.Fprintln(w)

		if len(h.Services) > 0 {
			fmt.Fprintln(w, "Services:")
			for _, svc := range h.Services {
				fmt.Fprintln(w)
				fmt.Fprintf(w, "  - Port: %d\n", svc.Port)
				fmt.Fprintf(w, "    Proto: %s\n", svc.Proto)
				fmt.Fprintf(w, "    Service: %s\n", svc.Service)
				if svc.Product != "" {
					fmt.Fprintf(w, "    Product: %s\n", svc.Product)
				}
				if svc.Version != "" {
					fmt.Fprintf(w, "    Version: %s\n", svc.Version)
				}
				if svc.Banner != "" {
					fmt.Fprintf(w, "    Banner: %s\n", svc.Banner)
				}
				if svc.Path != "" {
					fmt.Fprintf(w, "    Path: %s\n", svc.Path)
				}
				if svc.Vendor != "" {
					fmt.Fprintf(w, "    Vendor: %s\n", svc.Vendor)
				}
				if svc.Model != "" {
					fmt.Fprintf(w, "    Model: %s\n", svc.Model)
				}
				if svc.DisplayModel != "" {
					fmt.Fprintf(w, "    DisplayModel: %s\n", svc.DisplayModel)
				}
				if svc.Firmware != "" {
					fmt.Fprintf(w, "    Firmware: %s\n", svc.Firmware)
				}
				if svc.Build != "" {
					fmt.Fprintf(w, "    Build: %s\n", svc.Build)
				}
			}
			fmt.Fprintln(w)
		}

		if h.Vendor != "" || h.DeviceType != "" || h.Model != "" {
			fmt.Fprintln(w, "Fingerprint:")
			if h.Vendor != "" {
				fmt.Fprintf(w, "  Vendor: %s\n", h.Vendor)
			}
			if h.DeviceType != "" {
				fmt.Fprintf(w, "  DeviceType: %s\n", h.DeviceType)
			}
			if h.Model != "" {
				fmt.Fprintf(w, "  Model: %s\n", h.Model)
			}
			if h.DisplayModel != "" {
				fmt.Fprintf(w, "  DisplayModel: %s\n", h.DisplayModel)
			}
			if h.Firmware != "" {
				fmt.Fprintf(w, "  Firmware: %s\n", h.Firmware)
			}
			if h.OS != "" {
				fmt.Fprintf(w, "  OS: %s\n", h.OS)
			}
			fmt.Fprintln(w)
		}
	}

	if len(hosts) == 0 {
		fmt.Fprintln(w, "No hosts discovered.")
	} else {
		fmt.Fprintf(w, "\n[%d host(s) discovered]\n", len(hosts))
	}
	return nil
}

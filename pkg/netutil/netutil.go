package netutil

import (
	"encoding/binary"
	"fmt"
	"net"
)

// ExpandCIDR expands a CIDR notation into all host IP addresses.
func ExpandCIDR(cidr string) ([]net.IP, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}

	var ips []net.IP
	for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip); incrementIP(ip) {
		dst := make(net.IP, len(ip))
		copy(dst, ip)
		ips = append(ips, dst)
	}

	// Remove network and broadcast for IPv4 /31 and larger
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ParsePortRange parses a port range string like "1-1024" or "80,443,8080".
func ParsePortRange(s string) ([]int, error) {
	var ports []int
	var start, end int

	// Try range format first
	if n, _ := fmt.Sscanf(s, "%d-%d", &start, &end); n == 2 {
		if start < 1 || end > 65535 || start > end {
			return nil, fmt.Errorf("invalid port range: %s", s)
		}
		for p := start; p <= end; p++ {
			ports = append(ports, p)
		}
		return ports, nil
	}

	// Single port
	if n, _ := fmt.Sscanf(s, "%d", &start); n == 1 {
		if start < 1 || start > 65535 {
			return nil, fmt.Errorf("invalid port: %d", start)
		}
		return []int{start}, nil
	}

	return nil, fmt.Errorf("invalid port format: %s", s)
}

// IPToUint32 converts an IPv4 address to uint32.
func IPToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

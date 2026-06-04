package netutil

import (
	"net"
	"testing"
)

func TestExpandCIDR(t *testing.T) {
	tests := []struct {
		cidr    string
		count   int
		wantErr bool
	}{
		{"192.168.1.0/24", 254, false},
		{"10.0.0.0/30", 2, false},
		{"invalid", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.cidr, func(t *testing.T) {
			ips, err := ExpandCIDR(tt.cidr)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ExpandCIDR(%q) error = %v, wantErr %v", tt.cidr, err, tt.wantErr)
			}
			if !tt.wantErr && len(ips) != tt.count {
				t.Errorf("ExpandCIDR(%q) = %d IPs, want %d", tt.cidr, len(ips), tt.count)
			}
		})
	}
}

func TestExpandCIDR_FirstLast(t *testing.T) {
	ips, err := ExpandCIDR("192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	first := ips[0].String()
	last := ips[len(ips)-1].String()
	if first != "192.168.1.1" {
		t.Errorf("first IP = %s, want 192.168.1.1", first)
	}
	if last != "192.168.1.254" {
		t.Errorf("last IP = %s, want 192.168.1.254", last)
	}
}

func TestParsePortRange(t *testing.T) {
	tests := []struct {
		input   string
		count   int
		wantErr bool
	}{
		{"1-1024", 1024, false},
		{"80", 1, false},
		{"1-65535", 65535, false},
		{"0-100", 0, true},
		{"invalid", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			ports, err := ParsePortRange(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParsePortRange(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && len(ports) != tt.count {
				t.Errorf("ParsePortRange(%q) = %d ports, want %d", tt.input, len(ports), tt.count)
			}
		})
	}
}

func TestIPToUint32(t *testing.T) {
	ip := net.ParseIP("192.168.1.1")
	result := IPToUint32(ip)
	expected := uint32(0xC0A80101)
	if result != expected {
		t.Errorf("IPToUint32(%s) = %d, want %d", ip, result, expected)
	}
}

func BenchmarkExpandCIDR(b *testing.B) {
	for i := 0; i < b.N; i++ {
		ExpandCIDR("10.0.0.0/16")
	}
}

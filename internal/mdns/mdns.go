package mdns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"
)

// Entry represents a discovered mDNS service entry.
type Entry struct {
	IP       net.IP
	IPv6     net.IP
	Hostname string
	Port     int
	Service  string
	TXT      map[string]string
}

// StandardServices lists the mDNS service types to query.
var StandardServices = []string{
	"_http._tcp.local.",
	"_https._tcp.local.",
	"_smb._tcp.local.",
	"_workstation._tcp.local.",
	"_device-info._tcp.local.",
	"_afpovertcp._tcp.local.",
	"_qdiscover._tcp.local.",
	"_ssh._tcp.local.",
	"_ftp._tcp.local.",
	"_rsync._tcp.local.",
	"_printer._tcp.local.",
	"_ipp._tcp.local.",
	"_airplay._tcp.local.",
	"_raop._tcp.local.",
	"_googlecast._tcp.local.",
	"_companion-link._tcp.local.",
}

// Discoverer handles mDNS multicast and unicast discovery.
type Discoverer struct {
	timeout time.Duration
	logger  *zap.Logger
}

// NewDiscoverer creates a new mDNS discoverer.
func NewDiscoverer(timeout time.Duration, logger *zap.Logger) *Discoverer {
	return &Discoverer{timeout: timeout, logger: logger}
}

// Discover performs multicast mDNS discovery on the local network.
func (d *Discoverer) Discover(ctx context.Context, ips []net.IP) ([]Entry, error) {
	var mu sync.Mutex
	var entries []Entry

	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return nil, fmt.Errorf("failed to listen: %w", err)
	}
	defer conn.Close()

	mcastAddr := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

	// Send queries for each service type
	for _, svc := range StandardServices {
		msg := new(dns.Msg)
		msg.SetQuestion(svc, dns.TypePTR)
		msg.RecursionDesired = false
		buf, err := msg.Pack()
		if err != nil {
			continue
		}
		_, _ = conn.WriteTo(buf, mcastAddr)
	}

	// Listen for responses
	deadline := time.Now().Add(d.timeout)
	_ = conn.SetReadDeadline(deadline)

	buf := make([]byte, 65536)
	for {
		if ctx.Err() != nil {
			break
		}
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}

		resp := new(dns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			continue
		}

		parsed := d.parseResponse(resp, addr)
		mu.Lock()
		entries = append(entries, parsed...)
		mu.Unlock()
	}

	return entries, nil
}

// UnicastProbe sends unicast mDNS queries to a specific IP.
func (d *Discoverer) UnicastProbe(ctx context.Context, ip net.IP) ([]Entry, error) {
	var entries []Entry
	target := &net.UDPAddr{IP: ip, Port: 5353}

	conn, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	for _, svc := range StandardServices {
		if ctx.Err() != nil {
			return entries, nil
		}

		msg := new(dns.Msg)
		msg.SetQuestion(svc, dns.TypePTR)
		msg.RecursionDesired = false
		// Set unicast-response bit
		if len(msg.Question) > 0 {
			msg.Question[0].Qclass |= 1 << 15
		}

		buf, err := msg.Pack()
		if err != nil {
			continue
		}

		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write(buf); err != nil {
			continue
		}

		_ = conn.SetReadDeadline(time.Now().Add(d.timeout))
		respBuf := make([]byte, 65536)
		n, err := conn.Read(respBuf)
		if err != nil {
			continue
		}

		resp := new(dns.Msg)
		if err := resp.Unpack(respBuf[:n]); err != nil {
			continue
		}

		parsed := d.parseResponse(resp, target)
		entries = append(entries, parsed...)
	}

	return entries, nil
}

func (d *Discoverer) parseResponse(msg *dns.Msg, addr net.Addr) []Entry {
	var entries []Entry
	var ipv4 net.IP
	var ipv6 net.IP
	var hostname string
	srvMap := make(map[string]*Entry)

	// Extract from address
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		ipv4 = udpAddr.IP.To4()
	}

	allRRs := append(append(msg.Answer, msg.Ns...), msg.Extra...)

	// First pass: collect A/AAAA records
	for _, rr := range allRRs {
		switch r := rr.(type) {
		case *dns.A:
			ipv4 = r.A
			if hostname == "" {
				hostname = strings.TrimSuffix(r.Hdr.Name, ".")
			}
		case *dns.AAAA:
			ipv6 = r.AAAA
			if hostname == "" {
				hostname = strings.TrimSuffix(r.Hdr.Name, ".")
			}
		}
	}

	// Second pass: extract services
	for _, rr := range allRRs {
		switch r := rr.(type) {
		case *dns.PTR:
			svcName := extractServiceName(r.Hdr.Name)
			if svcName != "" {
				e := &Entry{
					IP:       ipv4,
					IPv6:     ipv6,
					Hostname: hostname,
					Service:  svcName,
					TXT:      make(map[string]string),
				}
				srvMap[r.Ptr] = e
			}
		case *dns.SRV:
			key := r.Hdr.Name
			if e, ok := srvMap[key]; ok {
				e.Port = int(r.Port)
				if hostname == "" {
					hostname = strings.TrimSuffix(r.Target, ".")
					e.Hostname = hostname
				}
			} else {
				svcName := extractServiceName(r.Hdr.Name)
				e := &Entry{
					IP:       ipv4,
					IPv6:     ipv6,
					Hostname: strings.TrimSuffix(r.Target, "."),
					Port:     int(r.Port),
					Service:  svcName,
					TXT:      make(map[string]string),
				}
				srvMap[key] = e
			}
		case *dns.TXT:
			key := r.Hdr.Name
			if e, ok := srvMap[key]; ok {
				for _, txt := range r.Txt {
					if k, v, found := strings.Cut(txt, "="); found {
						e.TXT[k] = v
					}
				}
			} else {
				// Create entry from TXT record
				svcName := extractServiceName(r.Hdr.Name)
				e := &Entry{
					IP:       ipv4,
					IPv6:     ipv6,
					Hostname: hostname,
					Service:  svcName,
					TXT:      make(map[string]string),
				}
				for _, txt := range r.Txt {
					if k, v, found := strings.Cut(txt, "="); found {
						e.TXT[k] = v
					}
				}
				srvMap[key] = e
			}
		}
	}

	for _, e := range srvMap {
		if e.IP == nil && ipv4 != nil {
			e.IP = ipv4
		}
		if e.IPv6 == nil && ipv6 != nil {
			e.IPv6 = ipv6
		}
		if e.Hostname == "" {
			e.Hostname = hostname
		}
		entries = append(entries, *e)
	}

	return entries
}

func extractServiceName(name string) string {
	// e.g. "_http._tcp.local." -> "_http._tcp"
	name = strings.TrimSuffix(name, ".")
	parts := strings.Split(name, ".")
	for i, p := range parts {
		if strings.HasPrefix(p, "_") && i+1 < len(parts) && (parts[i+1] == "_tcp" || parts[i+1] == "_udp") {
			return p + "." + parts[i+1]
		}
	}
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return name
}

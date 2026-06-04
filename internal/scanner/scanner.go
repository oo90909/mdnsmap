package scanner

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/mdnsmap/mdnsmap/internal/banner"
	"github.com/mdnsmap/mdnsmap/internal/fingerprint"
	"github.com/mdnsmap/mdnsmap/internal/mdns"
	"github.com/mdnsmap/mdnsmap/pkg/model"
	"github.com/mdnsmap/mdnsmap/pkg/netutil"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

// Config holds scanner configuration.
type Config struct {
	CIDR    string
	Ports   string
	Threads int
	Timeout time.Duration
	Logger  *zap.Logger
}

// Scanner orchestrates the mDNS scanning process.
type Scanner struct {
	cfg    Config
	logger *zap.Logger
}

// New creates a new Scanner instance.
func New(cfg Config) (*Scanner, error) {
	if _, err := netutil.ExpandCIDR(cfg.CIDR); err != nil {
		return nil, err
	}
	if cfg.Threads <= 0 {
		cfg.Threads = 200
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return &Scanner{cfg: cfg, logger: cfg.Logger}, nil
}

// Run executes the full scanning pipeline.
func (s *Scanner) Run(ctx context.Context) ([]model.Host, error) {
	s.logger.Info("Starting mDNS scan",
		zap.String("cidr", s.cfg.CIDR),
		zap.String("ports", s.cfg.Ports),
		zap.Int("threads", s.cfg.Threads),
	)

	// Phase 1: mDNS discovery
	entries, err := s.discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("mDNS discovery failed: %w", err)
	}
	s.logger.Info("mDNS discovery complete", zap.Int("entries", len(entries)))

	// Phase 2: Banner grabbing
	entries = s.grabBanners(ctx, entries)

	// Phase 3: Aggregate hosts
	hosts := s.aggregate(entries)

	// Phase 4: Fingerprint
	for i := range hosts {
		fingerprint.Identify(&hosts[i])
	}

	s.logger.Info("Scan complete", zap.Int("hosts", len(hosts)))
	return hosts, nil
}

func (s *Scanner) discover(ctx context.Context) ([]model.MDNSEntry, error) {
	ips, err := netutil.ExpandCIDR(s.cfg.CIDR)
	if err != nil {
		return nil, err
	}

	var mu sync.Mutex
	var allEntries []model.MDNSEntry

	// mDNS multicast discovery
	mdisc := mdns.NewDiscoverer(s.cfg.Timeout, s.logger)
	multicastEntries, err := mdisc.Discover(ctx, ips)
	if err != nil {
		s.logger.Warn("Multicast discovery error", zap.Error(err))
	}
	allEntries = append(allEntries, toModelEntries(multicastEntries)...)

	// Unicast mDNS probes per IP
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s.cfg.Threads)

	for _, ip := range ips {
		ip := ip
		g.Go(func() error {
			if gctx.Err() != nil {
				return nil
			}
			entries, err := mdisc.UnicastProbe(gctx, ip)
			if err != nil {
				s.logger.Debug("Unicast probe failed", zap.String("ip", ip.String()), zap.Error(err))
				return nil
			}
			mu.Lock()
			allEntries = append(allEntries, toModelEntries(entries)...)
			mu.Unlock()
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	return allEntries, nil
}

func (s *Scanner) grabBanners(ctx context.Context, entries []model.MDNSEntry) []model.MDNSEntry {
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s.cfg.Threads)

	for i := range entries {
		i := i
		g.Go(func() error {
			if gctx.Err() != nil {
				return nil
			}
			entry := &entries[i]
			svc := entry.Service
			ip := entry.IP.String()
			port := entry.Port

			switch {
			case svc == "_http._tcp" || svc == "_https._tcp":
				info := banner.GrabHTTP(gctx, ip, port, svc == "_https._tcp", s.cfg.Timeout)
				if info != nil {
					if entry.TXT == nil {
						entry.TXT = make(map[string]string)
					}
					for k, v := range info {
						entry.TXT["http_"+k] = v
					}
				}
			case svc == "_ssh._tcp":
				info := banner.GrabSSH(gctx, ip, port, s.cfg.Timeout)
				if info != nil {
					if entry.TXT == nil {
						entry.TXT = make(map[string]string)
					}
					for k, v := range info {
						entry.TXT["ssh_"+k] = v
					}
				}
			case svc == "_smb._tcp":
				info := banner.GrabSMB(gctx, ip, port, s.cfg.Timeout)
				if info != nil {
					if entry.TXT == nil {
						entry.TXT = make(map[string]string)
					}
					for k, v := range info {
						entry.TXT["smb_"+k] = v
					}
				}
			}
			return nil
		})
	}

	_ = g.Wait()
	return entries
}

func (s *Scanner) aggregate(entries []model.MDNSEntry) []model.Host {
	hostMap := make(map[string]*model.Host)

	for _, e := range entries {
		ip := e.IP.String()
		h, ok := hostMap[ip]
		if !ok {
			h = &model.Host{
				IP:       ip,
				Hostname: e.Hostname,
				Services: []model.Service{},
			}
			hostMap[ip] = h
		}
		if h.Hostname == "" && e.Hostname != "" {
			h.Hostname = e.Hostname
		}
		if e.IPv6 != nil && h.IPv6 == "" {
			h.IPv6 = e.IPv6.String()
		}

		svc := model.Service{
			Port:    e.Port,
			Proto:   "tcp",
			Service: cleanServiceName(e.Service),
			TXT:     e.TXT,
		}

		if e.TXT != nil {
			if v, ok := e.TXT["model"]; ok {
				svc.Model = v
			}
			if v, ok := e.TXT["displayModel"]; ok {
				svc.DisplayModel = v
			}
			if v, ok := e.TXT["fwVer"]; ok {
				svc.Firmware = v
			}
			if v, ok := e.TXT["fwBuildNum"]; ok {
				svc.Build = v
			}
			if v, ok := e.TXT["vendor"]; ok {
				svc.Vendor = v
			}
			if v, ok := e.TXT["path"]; ok {
				svc.Path = v
			}
			if v, ok := e.TXT["ssh_product"]; ok {
				svc.Product = v
			}
			if v, ok := e.TXT["ssh_version"]; ok {
				svc.Version = v
			}
			if v, ok := e.TXT["ssh_banner"]; ok {
				svc.Banner = v
			}
			if v, ok := e.TXT["http_server"]; ok {
				svc.Product = v
			}
			if v, ok := e.TXT["http_product"]; ok && svc.Product == "" {
				svc.Product = v
			}
			if v, ok := e.TXT["http_title"]; ok {
				if svc.Extra == nil {
					svc.Extra = make(map[string]string)
				}
				svc.Extra["title"] = v
			}
		}

		if !hasDuplicateService(h.Services, svc) {
			h.Services = append(h.Services, svc)
		}
	}

	hosts := make([]model.Host, 0, len(hostMap))
	for _, h := range hostMap {
		hosts = append(hosts, *h)
	}
	return hosts
}

func hasDuplicateService(services []model.Service, svc model.Service) bool {
	for _, s := range services {
		if s.Port == svc.Port && s.Service == svc.Service {
			return true
		}
	}
	return false
}

func cleanServiceName(s string) string {
	name := s
	if len(name) > 0 && name[0] == '_' {
		name = name[1:]
	}
	for _, suffix := range []string{"._tcp", "._udp"} {
		if len(name) > len(suffix) && name[len(name)-len(suffix):] == suffix {
			name = name[:len(name)-len(suffix)]
		}
	}
	return name
}

func toModelEntries(mEntries []mdns.Entry) []model.MDNSEntry {
	result := make([]model.MDNSEntry, len(mEntries))
	for i, e := range mEntries {
		result[i] = model.MDNSEntry{
			IP:       e.IP,
			IPv6:     e.IPv6,
			Hostname: e.Hostname,
			Port:     e.Port,
			Service:  e.Service,
			TXT:      e.TXT,
		}
	}
	return result
}

package banner

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// GrabHTTP performs HTTP banner grabbing.
func GrabHTTP(ctx context.Context, ip string, port int, isHTTPS bool, timeout time.Duration) map[string]string {
	scheme := "http"
	if isHTTPS {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d/", scheme, ip, port)

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; mdnsmap/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	result := make(map[string]string)

	if server := resp.Header.Get("Server"); server != "" {
		result["server"] = server
	}
	if xPowered := resp.Header.Get("X-Powered-By"); xPowered != "" {
		result["x_powered_by"] = xPowered
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyStr := string(body)

	// Extract title
	if title := extractTitle(bodyStr); title != "" {
		result["title"] = title
	}

	// Detect web apps from body
	if product := detectWebApp(bodyStr, resp.Header); product != "" {
		result["product"] = product
	}

	return result
}

// GrabSSH performs SSH banner grabbing.
func GrabSSH(ctx context.Context, ip string, port int, timeout time.Duration) map[string]string {
	addr := fmt.Sprintf("%s:%d", ip, port)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil
	}

	line = strings.TrimSpace(line)
	result := map[string]string{"banner": line}

	// Parse SSH-2.0-OpenSSH_9.6
	re := regexp.MustCompile(`SSH-[\d.]+-(\w+)(?:_(.+))?`)
	if matches := re.FindStringSubmatch(line); len(matches) >= 2 {
		result["product"] = matches[1]
		if len(matches) >= 3 && matches[2] != "" {
			result["version"] = matches[2]
		}
	}

	return result
}

// GrabSMB performs basic SMB banner detection.
func GrabSMB(ctx context.Context, ip string, port int, timeout time.Duration) map[string]string {
	addr := fmt.Sprintf("%s:%d", ip, port)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	// Send SMB negotiate request
	negotiate := buildSMBNegotiate()
	if _, err := conn.Write(negotiate); err != nil {
		return nil
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 36 {
		return nil
	}

	result := make(map[string]string)
	result["protocol"] = "smb"

	// Check for SMB2 signature
	if n >= 68 && string(buf[4:8]) == "\xfeSMB" {
		result["version"] = "SMB2+"
	} else if n >= 36 && string(buf[4:8]) == "\xffSMB" {
		result["version"] = "SMB1"
	}

	return result
}

func buildSMBNegotiate() []byte {
	// Minimal SMB1 negotiate protocol request
	payload := []byte{
		0x00, 0x00, 0x00, 0x55, // NetBIOS length
		0xff, 0x53, 0x4d, 0x42, // SMB magic
		0x72,                   // Command: Negotiate
		0x00, 0x00, 0x00, 0x00, // Status
		0x18,                                           // Flags
		0x53, 0xc8,                                     // Flags2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Extra
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Extra
		0x00, 0x00, 0x00, 0x00, // TreeID, PID
		0x00, 0x00, // UserID
		0x00, 0x00, // MultiplexID
		// Words
		0x00,
		// Byte count
		0x32, 0x00,
		// Dialects
		0x02, 0x4e, 0x54, 0x20, 0x4c, 0x4d, 0x20, 0x30,
		0x2e, 0x31, 0x32, 0x00, // NT LM 0.12
		0x02, 0x53, 0x4d, 0x42, 0x20, 0x32, 0x2e, 0x30,
		0x30, 0x32, 0x00, // SMB 2.002
		0x02, 0x53, 0x4d, 0x42, 0x20, 0x32, 0x2e, 0x3f,
		0x3f, 0x3f, 0x00, // SMB 2.???
	}
	return payload
}

var titleRe = regexp.MustCompile(`(?i)<title[^>]*>(.*?)</title>`)

func extractTitle(body string) string {
	matches := titleRe.FindStringSubmatch(body)
	if len(matches) >= 2 {
		title := strings.TrimSpace(matches[1])
		if len(title) > 128 {
			title = title[:128]
		}
		return title
	}
	return ""
}

func detectWebApp(body string, headers http.Header) string {
	server := strings.ToLower(headers.Get("Server"))
	bodyLower := strings.ToLower(body)

	// Synology DSM
	if strings.Contains(bodyLower, "synology") || strings.Contains(bodyLower, "diskstation") {
		return "Synology DSM"
	}
	// QNAP QTS
	if strings.Contains(bodyLower, "qnap") || strings.Contains(bodyLower, "qts") {
		return "QNAP QTS"
	}
	// TrueNAS
	if strings.Contains(bodyLower, "truenas") || strings.Contains(bodyLower, "freenas") {
		return "TrueNAS"
	}
	// OpenWRT
	if strings.Contains(bodyLower, "openwrt") || strings.Contains(bodyLower, "luci") {
		return "OpenWRT"
	}
	// MikroTik
	if strings.Contains(bodyLower, "mikrotik") || strings.Contains(bodyLower, "routeros") {
		return "MikroTik RouterOS"
	}
	// Ubiquiti UniFi
	if strings.Contains(bodyLower, "ubiquiti") || strings.Contains(bodyLower, "unifi") {
		return "Ubiquiti UniFi"
	}
	// pfSense
	if strings.Contains(bodyLower, "pfsense") {
		return "pfSense"
	}
	// Web servers from Server header
	switch {
	case strings.Contains(server, "nginx"):
		return "Nginx"
	case strings.Contains(server, "apache"):
		return "Apache"
	case strings.Contains(server, "caddy"):
		return "Caddy"
	case strings.Contains(server, "traefik"):
		return "Traefik"
	case strings.Contains(server, "openresty"):
		return "OpenResty"
	case strings.Contains(server, "iis"):
		return "IIS"
	case strings.Contains(server, "tomcat"):
		return "Tomcat"
	}

	return ""
}

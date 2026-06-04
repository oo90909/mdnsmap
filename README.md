# mdnsmap

Production-grade mDNS network asset mapping CLI tool.

Discovers devices on local networks via mDNS (Multicast DNS), performs banner grabbing, and fingerprints devices including NAS, routers, servers, and workstations.

## Build

```bash
go build -o mdnsmap .
```

Cross-compile (no CGO required):

```bash
GOOS=linux GOARCH=amd64 go build -o mdnsmap-linux .
GOOS=windows GOARCH=amd64 go build -o mdnsmap.exe .
GOOS=darwin GOARCH=arm64 go build -o mdnsmap-mac .
```

## Usage

```bash
# Basic scan
mdnsmap --cidr 192.168.1.0/24

# JSON output
mdnsmap --cidr 192.168.1.0/24 --json

# Custom thread count
mdnsmap --cidr 10.0.0.0/24 --ports 1-10000 --threads 500

# Verbose logging
mdnsmap --cidr 192.168.1.0/24 --verbose
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--cidr` | (required) | Target CIDR notation |
| `--ports` | `1-65535` | Port range |
| `--threads` | `200` | Concurrent workers |
| `--timeout` | `5` | Timeout per probe (seconds) |
| `--json` | `false` | JSON output format |
| `--verbose` | `false` | Debug logging |

## Features

- mDNS multicast + unicast discovery
- Service detection: HTTP, HTTPS, SMB, SSH, AFP, FTP, workstation, etc.
- Banner grabbing: HTTP headers, SSH version, SMB protocol
- Device fingerprinting: QNAP, Synology, Apple, TrueNAS, OpenWRT, MikroTik, Ubiquiti, pfSense
- Host aggregation (deduplication across services)
- High concurrency with configurable worker pools
- Graceful shutdown on SIGINT/SIGTERM

## Example Output

```
Host:
  IP: 192.168.1.100
  Hostname: slw-nas.local
  IPv6: fe80::265e:beff:fe69:a313

Services:

  - Port: 9
    Proto: tcp
    Service: workstation

  - Port: 445
    Proto: tcp
    Service: smb

  - Port: 5000
    Proto: tcp
    Service: qdiscover
    Vendor: QNAP
    Model: TS-X64
    DisplayModel: TS-464C
    Firmware: 5.2.9
    Build: 20260214

Fingerprint:
  Vendor: QNAP
  DeviceType: NAS
  Model: TS-X64
  Firmware: 5.2.9
```

## Testing

```bash
go test ./...
go test -bench=. ./pkg/netutil/
```

# OnlyPrints Bridge

> [Русская инструкция для стримеров (Russian Guide)](README.ru.md)

**OnlyPrints Bridge** is a lightweight, outbound-only agent that connects your 3D printer and camera on your local network to [OnlyPrints](https://onlyprints.cc) - with **no router port forwarding**, **no Home Assistant required**, and a **guided browser setup wizard**.

---

## Supported Printers & Cameras

| Printer / Stack | What you need | Telemetry | Camera | Hardware light blink |
|---|---|---|---|---|
| **Bambu Lab (LAN Mode)** (`X1`, `P1`, `A1`, `H2S`, etc.) | Printer IP, Serial Number, Access Code (from printer screen) | Yes (local MQTT) | Yes (built-in RTSPS or external camera) | Yes (opt-in, fail-closed) |
| **Klipper / Moonraker** (Voron, Creality K1/K2, Elegoo, Qidi, etc.) | Moonraker URL (e.g. `http://voron.local:7125`), optional API key | Yes | Auto-detected or custom RTSP / go2rtc | No |
| **PrusaLink** (MK4, XL, CORE One, Mini) | Printer URL + PrusaLink API key | Yes | Optional RTSP / go2rtc | No |
| **OctoPrint** (Marlin / USB printers) | OctoPrint URL + Application API key | Yes | Optional RTSP / go2rtc | No |
| **Generic Camera** (RTSP / go2rtc) | Stream URL (`rtsp://...` or go2rtc) | Camera only | Yes | No |
| **Hybrid** | Any printer adapter above + separate RTSP/go2rtc camera | Yes | External camera | Depends on printer |

---

## Quick Start (3 Steps, No Terminal Needed)

### 1. Download for your system
Download the latest executable for your computer or Raspberry Pi from **[GitHub Releases](../../releases/latest)**:

| Operating System | File |
|---|---|
| **Windows (64-bit)** | `onlyprints-bridge-windows-amd64.exe` |
| **macOS (Apple Silicon - M1/M2/M3/M4)** | `onlyprints-bridge-darwin-arm64` |
| **macOS (Intel)** | `onlyprints-bridge-darwin-amd64` |
| **Linux (x86_64)** | `onlyprints-bridge-linux-amd64` |
| **Linux ARM64 (Raspberry Pi 4/5)** | `onlyprints-bridge-linux-arm64` |

*(Tip: put the file in a permanent folder where you have write permissions, e.g. `~/OnlyPrints/` or `C:\OnlyPrints\`, so configuration stays alongside it.)*

### 2. Run the Setup Wizard
- **Windows:** double-click `onlyprints-bridge-windows-amd64.exe`. If Windows SmartScreen warns about an unrecognized app, click **More info -> Run anyway**.
- **macOS:** mark it executable once and open it:
  ```sh
  chmod +x onlyprints-bridge-darwin-arm64
  ./onlyprints-bridge-darwin-arm64
  ```
  If macOS Gatekeeper blocks an unsigned binary, open **System Settings -> Privacy & Security -> Open Anyway** (or Right-click -> Open).
- **Linux / Raspberry Pi (with display):**
  ```sh
  chmod +x onlyprints-bridge-linux-arm64
  ./onlyprints-bridge-linux-arm64
  ```
- **Headless Linux / SSH (no browser on the device):**
  ```sh
  ./onlyprints-bridge-linux-arm64 setup --no-browser
  ```
  It prints a one-time `http://127.0.0.1:...` setup URL that you can open via SSH port forwarding (`ssh -L <port>:127.0.0.1:<port> user@pi`).

On first launch, Bridge automatically opens a local setup page (`http://127.0.0.1:...`) in your browser. You can re-open the wizard anytime with `./onlyprints-bridge setup`.

### 3. Follow the 3 Wizard Steps
1. **Find your printer:** click **Scan local network** (uses Bambu SSDP and mDNS/DNS-SD discovery) or pick your printer type manually, enter its IP/credentials, and click **Test connection**.
2. **Pair with OnlyPrints:** keep the default server (`https://onlyprints.cc`), click **Start pairing**, then click the generated link (`https://onlyprints.cc/admin?pair=XXXX-XXXX`) to approve the device in your OnlyPrints Studio with your Passkey.
3. **Done:** Bridge saves your encrypted device identity and printer config locally (private file permissions) and starts streaming whenever you press **Start stream** in OnlyPrints Studio.

---

## Security & Privacy Model

OnlyPrints Bridge is designed so your home network and printer stay safe even if something outside goes wrong:

- **Outbound-only:** Bridge connects out over TLS 1.3 (`wss://bridge.onlyprints.cc:8443/ws/bridge/v1`) and publishes video over RTMPS (`ingest.onlyprints.cc:1936`). You never open inbound ports on your router.
- **Strong cryptographic binding:** Control sessions use TLS 1.3, RFC 9266 `tls-exporter` channel binding, and mutual Ed25519 signatures anchored to pinned platform public root keys.
- **`while_printing` privacy guard (default):** By default, remote stream start commands are rejected unless your printer is actively printing, and an active stream automatically stops if printing finishes or telemetry goes stale.
- **Local-only credentials:** Printer access codes, API keys, and RTSP passwords stay strictly on your machine (`0600` on Unix, owner-only ACL on Windows) and are never sent to OnlyPrints.
- **LAN-only SSRF protection:** Printer and camera adapters only connect to private LAN/loopback targets, reject cloud metadata endpoints, disable redirects, and redact local IP addresses and serial numbers from telemetry and logs.
- **Fail-closed hardware actions:** Optional chamber-light blink is disabled by default (`actions_enabled: false`), rate-limited, requires active printing, and verifies light restoration after blinking.

See [SECURITY.md](SECURITY.md) for the full security policy and vulnerability reporting.

---

## Running in the Background (Linux / Docker)

After completing the setup wizard once (which creates `identity.json` and `adapters.json` in your Bridge state directory):

### Systemd service example
```ini
[Unit]
Description=OnlyPrints Bridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/onlyprints-bridge
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### Docker
Build the minimal distroless container (`USER 65532:65532`, read-only rootfs compatible):
```sh
docker build -t onlyprints-bridge:local .
```
Mount your state directory at `/var/lib/onlyprints-bridge` and provide `OP_BRIDGE_ROOT_PKS_FILE` (or bake `PLATFORM_ROOTS` at build time).

---

## Verifying Downloads

Every release includes a `SHA256SUMS` file. Download both `SHA256SUMS` and your platform binary from the release page, then verify:

```sh
# Linux
sha256sum -c --ignore-missing SHA256SUMS

# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS
```

Checksums verify download integrity against corruption. The built-in local updater separately verifies an offline-signed release manifest against embedded public keys and always requires explicit local confirmation before replacing the binary.

---

## Building From Source

Requires Go (version listed in `go.mod`), `make`, and Node.js (for JS syntax validation).

```sh
make build
make vet vet-windows test
node --check internal/bridge/setupui/setup.js
```

### Reproducible Release Builds (All 5 Platforms)

Release packagers embed `PLATFORM_ROOTS` - a compact JSON array of base64-encoded Ed25519 **public** keys (never private keys). Optionally set `RELEASE_ROOTS` if offline update manifests use separate signing keys. Development builds without embedded roots cannot complete trusted pairing unless `OP_BRIDGE_ROOT_PKS_FILE` is provided.

```sh
make build-all DIST_DIR=dist VERSION=v0.1.0 PLATFORM_ROOTS="$PLATFORM_ROOTS"
cd dist
sha256sum -c SHA256SUMS
```

All release binaries are built with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, and `-ldflags "-s -w -buildid="` for deterministic output.

---

## License

MIT License - see [LICENSE](LICENSE).

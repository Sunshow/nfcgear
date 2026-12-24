package serialx

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"go.bug.st/serial"
)

// PortInfo describes a discovered serial port with human-friendly hints.
type PortInfo struct {
	Path     string `json:"path"`
	Label    string `json:"label"`
	Hint     string `json:"hint"`
	IsUSB    bool   `json:"isUsb"`
	IsSystem bool   `json:"isSystem"`
}

// Display returns the single-line selector text for UI dropdowns.
func (p PortInfo) Display() string {
	if p.Hint == "" {
		return p.Path
	}
	return p.Path + "  (" + p.Hint + ")"
}

// ExtractPath recovers the raw device path from a Display() option string.
func ExtractPath(display string) string {
	display = strings.TrimSpace(display)
	if idx := strings.Index(display, "  ("); idx > 0 {
		return strings.TrimSpace(display[:idx])
	}
	return display
}

// ListPorts enumerates serial ports across macOS, Windows, and Linux without CGO.
func ListPorts(includeSystem bool) ([]PortInfo, error) {
	raw, err := serial.GetPortsList()
	if err != nil {
		return nil, err
	}
	return NormalizePorts(raw, runtime.GOOS, includeSystem), nil
}

// NormalizePorts deduplicates, classifies, and sorts raw port paths for goos.
func NormalizePorts(raw []string, goos string, includeSystem bool) []PortInfo {
	seen := make(map[string]bool, len(raw))
	hasCU := make(map[string]bool, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "/dev/cu.") {
			hasCU[strings.TrimPrefix(p, "/dev/cu.")] = true
		}
	}

	var all []PortInfo
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		// On macOS, /dev/tty.<name> blocks waiting for carrier detect whereas
		// /dev/cu.<name> is the call-out device required for PN532/PCR532 UART.
		if goos == "darwin" && strings.HasPrefix(p, "/dev/tty.") {
			suffix := strings.TrimPrefix(p, "/dev/tty.")
			if hasCU[suffix] {
				continue
			}
		}
		seen[p] = true
		all = append(all, classifyPort(p, goos))
	}

	slices.SortFunc(all, func(a, b PortInfo) int {
		if a.IsUSB != b.IsUSB {
			if a.IsUSB {
				return -1
			}
			return 1
		}
		if a.IsSystem != b.IsSystem {
			if !a.IsSystem {
				return -1
			}
			return 1
		}
		return comparePortNames(a.Path, b.Path)
	})

	if includeSystem {
		return all
	}
	var filtered []PortInfo
	for _, p := range all {
		if !p.IsSystem {
			filtered = append(filtered, p)
		}
	}
	return filtered
}

func classifyPort(path, goos string) PortInfo {
	base := filepath.Base(path)
	low := strings.ToLower(base)
	info := PortInfo{
		Path:  path,
		Label: base,
	}

	switch goos {
	case "darwin":
		switch {
		case strings.Contains(low, "wchusbserial"):
			info.IsUSB = true
			info.Hint = "CH340/CH341 USB 读卡器"
		case strings.Contains(low, "usbserial"):
			info.IsUSB = true
			info.Hint = "USB 串口读卡器"
		case strings.Contains(low, "slab_usbtouart") || strings.Contains(low, "cp210"):
			info.IsUSB = true
			info.Hint = "CP210x USB 串口"
		case strings.Contains(low, "usbmodem"):
			info.IsUSB = true
			info.Hint = "USB CDC 串口"
		case strings.Contains(low, "bluetooth") || strings.Contains(low, "debug-console") || strings.Contains(low, "wlan"):
			info.IsSystem = true
			info.Hint = "系统内置端口"
		}
	case "linux":
		switch {
		case strings.HasPrefix(low, "ttyusb"):
			info.IsUSB = true
			info.Hint = linuxSysfsUSBProduct(base, "USB 串口读卡器")
		case strings.HasPrefix(low, "ttyacm"):
			info.IsUSB = true
			info.Hint = linuxSysfsUSBProduct(base, "USB CDC 串口")
		case strings.HasPrefix(low, "ttys") || strings.HasPrefix(low, "ttyama"):
			info.IsSystem = true
			info.Hint = "主板串口"
		}
	case "windows":
		if strings.HasPrefix(low, "com") {
			info.IsUSB = true
			info.Hint = "串行端口"
		}
	}
	return info
}

func linuxSysfsUSBProduct(ttyName, fallback string) string {
	devLink := filepath.Join("/sys/class/tty", ttyName, "device")
	resolved, err := filepath.EvalSymlinks(devLink)
	if err != nil {
		return fallback
	}
	dir := resolved
	for range 4 {
		prodBytes, err := os.ReadFile(filepath.Join(dir, "product"))
		if err == nil {
			if prod := strings.TrimSpace(string(prodBytes)); prod != "" {
				return prod
			}
		}
		vidBytes, errV := os.ReadFile(filepath.Join(dir, "idVendor"))
		pidBytes, errP := os.ReadFile(filepath.Join(dir, "idProduct"))
		if errV == nil && errP == nil {
			vid := strings.ToLower(strings.TrimSpace(string(vidBytes)))
			pid := strings.ToLower(strings.TrimSpace(string(pidBytes)))
			switch vid {
			case "1a86":
				return "WCH CH340/CH341 (" + vid + ":" + pid + ")"
			case "10c4":
				return "CP210x (" + vid + ":" + pid + ")"
			case "0403":
				return "FTDI (" + vid + ":" + pid + ")"
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir || parent == "/" {
			break
		}
		dir = parent
	}
	return fallback
}

func comparePortNames(a, b string) int {
	pa, na, oka := splitTrailingDigits(a)
	pb, nb, okb := splitTrailingDigits(b)
	if oka && okb && strings.EqualFold(pa, pb) {
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

func splitTrailingDigits(s string) (string, int, bool) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == len(s) {
		return s, 0, false
	}
	n, err := strconv.Atoi(s[i:])
	if err != nil {
		return s, 0, false
	}
	return s[:i], n, true
}

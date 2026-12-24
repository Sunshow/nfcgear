package serialx

import "testing"

func TestNormalizePortsDarwin(t *testing.T) {
	raw := []string{
		"/dev/tty.Bluetooth-Incoming-Port",
		"/dev/cu.Bluetooth-Incoming-Port",
		"/dev/tty.usbserial-110",
		"/dev/cu.usbserial-110",
		"/dev/cu.wchusbserial1420",
		"/dev/cu.debug-console",
	}

	usbOnly := NormalizePorts(raw, "darwin", false)
	if len(usbOnly) != 2 {
		t.Fatalf("expected 2 USB ports, got %d: %+v", len(usbOnly), usbOnly)
	}
	if usbOnly[0].Path != "/dev/cu.usbserial-110" || usbOnly[1].Path != "/dev/cu.wchusbserial1420" {
		t.Fatalf("unexpected port ordering: %+v", usbOnly)
	}
	if ExtractPath(usbOnly[1].Display()) != "/dev/cu.wchusbserial1420" {
		t.Fatalf("ExtractPath failed on %q", usbOnly[1].Display())
	}

	withSys := NormalizePorts(raw, "darwin", true)
	if len(withSys) != 4 {
		t.Fatalf("expected 4 deduplicated cu.* ports, got %d: %+v", len(withSys), withSys)
	}
}

func TestNaturalPortSortWindows(t *testing.T) {
	raw := []string{"COM12", "COM3", "COM1", "COM9"}
	got := NormalizePorts(raw, "windows", true)
	want := []string{"COM1", "COM3", "COM9", "COM12"}
	for i, w := range want {
		if got[i].Path != w {
			t.Fatalf("at %d: got %s, want %s", i, got[i].Path, w)
		}
	}
}

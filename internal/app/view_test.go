package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestAllViewsRenderAndSector0BCCGuard(t *testing.T) {
	a := New()
	tt := ui.NewTester(a.View, 1260, 820)

	// Verify every workspace mounts and lays out cleanly without panics.
	for _, page := range []string{PageOverview, PageSector0, PageClassic, PageKeys, PageNTAG, PageTools} {
		a.Page.Set(page)
		tt.Frame()
	}

	// Switch to Sector 0 Studio and test bidirectional UID -> BCC computation
	a.Page.Set(PageSector0)
	tt.Frame()

	a.S0UIDInput.Set("DEADBEEF")
	a.RecomputeS0FromFields()
	tt.Frame()

	raw := a.S0RawBlock0.Peek()
	// 0xDE ^ 0xAD ^ 0xBE ^ 0xEF = 0x22
	if !strings.HasPrefix(raw, "DEADBEEF22") {
		t.Fatalf("expected auto-computed BCC 0x22 in %s", raw)
	}

	// Corrupt BCC byte and verify ActionWriteBlock0 intercepts it without opening confirm modal
	a.S0RawBlock0.Set("DEADBEEFFF" + raw[10:])
	tt.Frame()
	a.ActionWriteBlock0()
	tt.Frame()
	if a.ConfirmOpen.Peek() {
		t.Fatal("ConfirmOpen should NOT open when Block 0 BCC is invalid")
	}

	// Fix BCC via UI button and verify ActionWriteBlock0 opens the safety confirmation dialog
	if err := tt.Click("一键自动修正 BCC"); err != nil {
		t.Fatalf("clicking fix BCC button failed: %v", err)
	}
	if !strings.HasPrefix(a.S0RawBlock0.Peek(), "DEADBEEF22") {
		t.Fatalf("BCC button did not fix raw Block 0: %s", a.S0RawBlock0.Peek())
	}

	a.ActionWriteBlock0()
	tt.Frame()
	if !a.ConfirmOpen.Peek() {
		t.Fatal("ConfirmOpen should open when Block 0 preflight passes")
	}
	a.ConfirmOpen.Set(false)
	tt.Frame()

	if u := tt.Untracked(); len(u) > 0 {
		t.Errorf("untracked signal reads found: %v", u)
	}
}

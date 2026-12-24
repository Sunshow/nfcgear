package app

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nfcgear/internal/nfc"
	"nfcgear/internal/serialx"
)

func TestAllViewsRenderAndSector0BCCGuard(t *testing.T) {
	a := New()
	tt := ui.NewTester(a.View, 1260, 820)

	// Verify every workspace mounts and lays out cleanly without panics (including active/paused watch UI states).
	for _, page := range []string{PageOverview, PageSector0, PageClassic, PageKeys, PageNTAG, PageTools} {
		a.Page.Set(page)
		tt.Frame()
	}
	a.Page.Set(PageOverview)
	a.Watching.Set(true)
	tt.Frame()
	a.CardInField.Set(true)
	a.WatchAutoRead.Set(true)
	tt.Frame()
	a.WatchPaused.Set(true)
	tt.Frame()
	a.Watching.Set(false)
	a.WatchPaused.Set(false)
	a.CardInField.Set(false)
	a.WatchAutoRead.Set(false)
	tt.Frame()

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

// virtualWatchPN532 simulates an exclusive serial PN532 reader with hot-swappable CUID cards.
type virtualWatchPN532 struct {
	mu       sync.Mutex
	portOpen atomic.Bool
	txBuf    []byte
	rxQueue  []byte
	regs     map[uint16]byte
	blocks   *[64][16]byte
	authedS  int
}

func makeCUIDBlocks(uid4Hex, blk4Hex string) *[64][16]byte {
	var b [64][16]byte
	b0, _ := nfc.BuildBlock0(uid4Hex, 0x08, "0400", "")
	copy(b[0][:], b0)
	if blk4Hex != "" {
		b4, _ := nfc.ParseHexBytes(blk4Hex, 16)
		copy(b[4][:], b4)
	}
	tr, _ := nfc.ParseHexBytes("FFFFFFFFFFFFFF078069FFFFFFFFFFFF", 16)
	for i := 1; i < 64; i++ {
		if nfc.IsTrailerBlock(i) {
			copy(b[i][:], tr)
		}
	}
	return &b
}

func newVirtualWatchPN532() *virtualWatchPN532 {
	return &virtualWatchPN532{
		regs:    map[uint16]byte{0x6302: 0x80, 0x6303: 0x80},
		authedS: -1,
	}
}

func (v *virtualWatchPN532) SetCard(blocks *[64][16]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.blocks = blocks
	v.authedS = -1
}

func (v *virtualWatchPN532) Opener() serialx.Opener {
	return func(string, int) (serialx.Transport, error) {
		if v.portOpen.Swap(true) {
			return nil, fmt.Errorf("serial port contention: opened while already held")
		}
		v.mu.Lock()
		v.txBuf = nil
		v.rxQueue = nil
		v.mu.Unlock()
		return v, nil
	}
}

func (v *virtualWatchPN532) Flush() error                      { return nil }
func (v *virtualWatchPN532) ResetBuffers() error               { return nil }
func (v *virtualWatchPN532) SetReadTimeout(time.Duration) error { return nil }
func (v *virtualWatchPN532) Close() error {
	v.portOpen.Store(false)
	return nil
}

func (v *virtualWatchPN532) Read(p []byte) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.rxQueue) == 0 {
		return 0, errors.New("timeout")
	}
	n := copy(p, v.rxQueue)
	v.rxQueue = v.rxQueue[n:]
	return n, nil
}

func (v *virtualWatchPN532) Write(p []byte) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.txBuf = append(v.txBuf, p...)
	for {
		kind, payload, err := nfc.DecodeFrame(&v.txBuf)
		if err != nil || kind == nfc.FrameNone {
			break
		}
		if kind == nfc.FrameAck {
			continue
		}
		if kind == nfc.FrameData && len(payload) >= 2 && payload[0] == 0xD4 {
			v.rxQueue = append(v.rxQueue, nfc.ACKFrame...)
			reply := v.handleCmd(payload[1], payload[2:])
			enc, _ := nfc.EncodeFrame(append([]byte{0xD5, payload[1] + 1}, reply...))
			v.rxQueue = append(v.rxQueue, enc...)
		}
	}
	return len(p), nil
}

func (v *virtualWatchPN532) handleCmd(cmd byte, args []byte) []byte {
	switch cmd {
	case 0x14, 0x32: // SAMConfiguration / RFConfiguration
		v.authedS = -1
		return nil
	case 0x02: // GetFirmwareVersion
		return []byte{0x32, 0x01, 0x06, 0x07}
	case 0x06: // ReadRegister
		return []byte{v.regs[uint16(args[0])<<8|uint16(args[1])]}
	case 0x08: // WriteRegister
		v.regs[uint16(args[0])<<8|uint16(args[1])] = args[2]
		return nil
	case 0x4A: // InListPassiveTarget
		if v.blocks == nil {
			return []byte{0x00}
		}
		b0 := v.blocks[0]
		v.authedS = -1
		return []byte{0x01, 0x01, b0[6], b0[7], b0[5], 0x04, b0[0], b0[1], b0[2], b0[3]}
	case 0x42: // InCommunicateThru (CUID does not answer Gen1a backdoor)
		return []byte{0x01}
	case 0x40: // InDataExchange
		if v.blocks == nil || len(args) < 2 {
			return []byte{0x01}
		}
		switch args[1] {
		case 0x60, 0x61:
			blk := int(args[2])
			if !bytes.Equal(args[9:13], v.blocks[0][0:4]) {
				return []byte{0x14}
			}
			v.authedS = blk / 4
			return []byte{0x00}
		case 0x30:
			blk := int(args[2])
			if v.authedS != blk/4 {
				return []byte{0x14}
			}
			out := append([]byte{0x00}, v.blocks[blk][:]...)
			if nfc.IsTrailerBlock(blk) {
				for i := 1; i <= 6; i++ {
					out[i] = 0x00
				}
			}
			return out
		case 0xA0:
			blk := int(args[2])
			if v.authedS != blk/4 || len(args) < 19 {
				return []byte{0x14}
			}
			copy(v.blocks[blk][:], args[3:19])
			if blk == 0 {
				v.authedS = -1
			}
			return []byte{0x00}
		}
	}
	return []byte{0x01}
}

func waitUntilUI(t *testing.T, a *App, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var ok bool
		a.evalUI(nil, func() {
			ok = cond()
		})
		if ok {
			return
		}
		time.Sleep(12 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestContinuousWatchAutoReadAndPreemption(t *testing.T) {
	t.Setenv("NFCGEAR_DATA_DIR", t.TempDir())

	sim := newVirtualWatchPN532()
	a := New()
	a.Opener = sim.Opener()
	a.SelectedPort.Set("/dev/cu.usbserial-sim")
	a.WatchPollInterval = 25 * time.Millisecond
	defer func() {
		a.StopWatch("")
		a.stopWatchLoopAndWait()
	}()

	// 1. Start Continuous Watch with empty RF field
	a.ActionToggleWatch()
	waitUntilUI(t, a, 2*time.Second, "reader connection in watch mode", func() bool {
		return a.Watching.Peek() && a.Connected.Peek()
	})
	var inField bool
	a.evalUI(nil, func() { inField = a.CardInField.Peek() })
	if inField {
		t.Fatal("expected CardInField=false when no card is on reader")
	}

	// 2. Place Card 1 ("11223344") -> auto-detected once, debounced while resting
	card1Payload := "CAFEBABE00112233445566778899AABB"
	card1 := makeCUIDBlocks("11223344", card1Payload)
	sim.SetCard(card1)

	waitUntilUI(t, a, 2*time.Second, "Card 1 detection", func() bool {
		return a.HasCard.Peek() && a.CardInField.Peek() && a.CurrentCard.Peek().UID == "11223344"
	})
	time.Sleep(90 * time.Millisecond) // Let 3+ additional polls run while Card 1 stays in field
	var count int
	a.evalUI(nil, func() { count = a.WatchCount.Peek() })
	if count != 1 {
		t.Fatalf("expected same-card debounce WatchCount=1, got %d", count)
	}

	// 3. Enable WatchAutoRead while Card 1 is resting -> immediately reads all 64 blocks & archives
	a.evalUI(nil, func() { a.WatchAutoRead.Set(true) })
	waitUntilUI(t, a, 3*time.Second, "Card 1 auto full-read", func() bool {
		doc := a.Doc.Peek()
		return doc != nil && doc.Card.UID == "11223344" && doc.Blocks[4] == card1Payload
	})

	// 4. Smart Preemption (智能让位): run a foreground Block 0 write WITHOUT manually stopping watch!
	newB0, _ := nfc.BuildBlock0("A1B2C3D4", 0x08, "0400", "")
	writeDone := make(chan error, 1)
	a.RunHardwareTask("写入 0 块测试", func(r *nfc.Reader, _ func(float64, string)) error {
		res, err := r.WriteBlock0(nfc.WriteBlock0Options{
			Mode:        nfc.MagicCUID,
			ExpectedUID: "11223344",
			Block0:      newB0,
			Keys:        []string{"FFFFFFFFFFFF"},
		})
		if err == nil {
			a.applyDetectedCard(nfc.ClassifyCard(newB0[0:4], newB0[6:8], newB0[5]))
			_ = res
		}
		writeDone <- err
		return err
	})

	if err := <-writeDone; err != nil {
		t.Fatalf("preempting foreground WriteBlock0 failed: %v", err)
	}

	// Verify watch automatically resumed without port contention or duplicate counting of A1B2C3D4
	waitUntilUI(t, a, 2*time.Second, "watch auto-resume after foreground write", func() bool {
		return !a.Busy.Peek() && a.Watching.Peek() && !a.WatchPaused.Peek() && a.CurrentCard.Peek().UID == "A1B2C3D4"
	})
	time.Sleep(80 * time.Millisecond)
	a.evalUI(nil, func() { count = a.WatchCount.Peek() })
	if count != 1 {
		t.Fatalf("expected resumed watch not to re-trigger on seeded UID A1B2C3D4, got WatchCount=%d", count)
	}

	// 5. Lift Card 1 -> CardInField becomes false while last UID stays visible on screen
	sim.SetCard(nil)
	waitUntilUI(t, a, 2*time.Second, "card removal detection", func() bool {
		return !a.CardInField.Peek()
	})
	var keptUID string
	a.evalUI(nil, func() { keptUID = a.CurrentCard.Peek().UID })
	if keptUID != "A1B2C3D4" {
		t.Fatalf("expected last scanned UID A1B2C3D4 to remain visible after lifting card, got %s", keptUID)
	}

	// 6. Place Card 2 ("55667788") -> auto-detected & auto-read immediately!
	card2Payload := "DEADC0DE887766554433221100FFEEDD"
	sim.SetCard(makeCUIDBlocks("55667788", card2Payload))
	waitUntilUI(t, a, 3*time.Second, "Card 2 detection & auto-read", func() bool {
		doc := a.Doc.Peek()
		return a.CardInField.Peek() &&
			a.CurrentCard.Peek().UID == "55667788" &&
			a.WatchCount.Peek() == 2 &&
			doc != nil && doc.Blocks[4] == card2Payload
	})
}

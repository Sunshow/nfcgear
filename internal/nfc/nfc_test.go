package nfc

import (
	"bytes"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nfcgear/internal/serialx"
)

func TestFrameCodecAndFragmentation(t *testing.T) {
	for _, size := range []int{2, 32, 254, 255, 512, 1024} {
		payload := bytes.Repeat([]byte{0xD5, 0x4B}, size/2)
		if len(payload) < size {
			payload = append(payload, 0xAA)
		}
		frame, err := EncodeFrame(payload)
		if err != nil {
			t.Fatalf("EncodeFrame(%d) error: %v", size, err)
		}

		// Prepend line noise + ACK + frame and feed 1 byte at a time
		stream := append([]byte{0x55, 0x00, 0x99}, ACKFrame...)
		stream = append(stream, frame...)

		var buf []byte
		gotAck := false
		var gotData []byte
		for _, b := range stream {
			buf = append(buf, b)
			for {
				kind, data, derr := DecodeFrame(&buf)
				if derr != nil {
					t.Fatalf("DecodeFrame(%d) error: %v", size, derr)
				}
				if kind == FrameNone {
					break
				}
				if kind == FrameAck {
					gotAck = true
				} else if kind == FrameData {
					gotData = data
				}
			}
		}
		if !gotAck {
			t.Fatalf("size %d: missed ACK frame", size)
		}
		if !bytes.Equal(gotData, payload) {
			t.Fatalf("size %d: decoded payload mismatch", size)
		}
	}
}

func TestKnownCRCA(t *testing.T) {
	cases := []struct {
		inHex  string
		crcHex string
	}{
		{"5000", "57CD"}, // ISO14443A HLTA
		{"3000", "02A8"}, // MIFARE READ block 0
		{"A000", "5FB1"}, // MIFARE WRITE block 0
		{"E100", "E1EE"}, // UFUID Lock E100
		{"E000", "39F7"}, // UFUID Lock E000
		{"85000000000000000000000000000008", "1847"}, // UFUID Lock config payload
	}
	for _, tc := range cases {
		in, _ := hex.DecodeString(tc.inHex)
		crc := CRCA(in)
		got := FormatHexUpper(crc[:])
		if got != tc.crcHex {
			t.Fatalf("CRCA(%s) = %s, want %s", tc.inHex, got, tc.crcHex)
		}
		if !VerifyCRCA(AppendCRCA(in)) {
			t.Fatalf("VerifyCRCA failed for %s", tc.inHex)
		}
	}
}

func TestBlock0AccessBitsValueBlockAndFormats(t *testing.T) {
	b0, err := BuildBlock0("11223344", 0x08, "0400", "")
	if err != nil {
		t.Fatalf("BuildBlock0 failed: %v", err)
	}
	info, err := InspectBlock0(b0)
	if err != nil || !info.BCCValid || info.ExpectedBCC != (0x11^0x22^0x33^0x44) {
		t.Fatalf("unexpected InspectBlock0: %+v, err=%v", info, err)
	}
	if _, err := BuildBlock0("88112233", 0x08, "0400", ""); err == nil {
		t.Fatal("expected Cascade Tag 0x88 first byte to be rejected")
	}

	// Access bits round-trip
	acl, err := EncodeAccessBits([4]byte{0, 0, 0, 1}, 0x69)
	if err != nil || FormatHexUpper(acl[:]) != "FF078069" {
		t.Fatalf("EncodeAccessBits factory got %s, err=%v", FormatHexUpper(acl[:]), err)
	}
	dec, err := DecodeAccessBits(acl[:])
	if err != nil || !dec.IsFactory || dec.Conditions != [4]byte{0, 0, 0, 1} {
		t.Fatalf("DecodeAccessBits failed: %+v, err=%v", dec, err)
	}
	badACL := [4]byte{0xFE, 0x07, 0x80, 0x69}
	if _, err := DecodeAccessBits(badACL[:]); err == nil {
		t.Fatal("expected corrupted access bits to fail redundancy check")
	}

	// Value block round-trip
	vb := EncodeValueBlock(-2580, 5)
	val, addr, ok := DecodeValueBlock(vb)
	if !ok || val != -2580 || addr != 5 {
		t.Fatalf("DecodeValueBlock got (%d, %d, %v)", val, addr, ok)
	}

	// Document format round-trips (.json, .mfd, .mct, .eml)
	doc, err := NewBlankFactoryDocument(64, "3A4B5C6D")
	if err != nil {
		t.Fatal(err)
	}
	doc.Blocks[4] = FormatHexUpper(vb)
	for _, ext := range []string{".json", ".mfd", ".mct", ".eml"} {
		out, err := doc.ExportBytes(ext)
		if err != nil {
			t.Fatalf("ExportBytes(%s) failed: %v", ext, err)
		}
		parsed, err := ParseDocumentBytes("test"+ext, out)
		if err != nil {
			t.Fatalf("ParseDocumentBytes(%s) failed: %v", ext, err)
		}
		diffs, _ := CompareDocuments(doc, parsed)
		if len(diffs) != 0 {
			t.Fatalf("round-trip %s produced %d diffs: %+v", ext, len(diffs), diffs)
		}
	}
}

func TestNDEFAndType4Emulator(t *testing.T) {
	urlMsg, err := EncodeNDEFURL("https://mygo.run/docs")
	if err != nil {
		t.Fatal(err)
	}
	tlv, err := WrapType2TLV(urlMsg)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := ParseNDEFFromType2(tlv)
	if err != nil || len(recs) != 1 || recs[0].Detail != "https://mygo.run/docs" {
		t.Fatalf("ParseNDEFFromType2 unexpected: %+v, err=%v", recs, err)
	}

	emu, err := NewType4Emulator(urlMsg)
	if err != nil {
		t.Fatal(err)
	}
	// Select AID -> Select CC -> Read CC -> Select NDEF -> Read NDEF
	if !bytes.Equal(emu.Respond([]byte{0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01}), []byte{0x90, 0x00}) {
		t.Fatal("Type4 AID select failed")
	}
	if !bytes.Equal(emu.Respond([]byte{0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04}), []byte{0x90, 0x00}) {
		t.Fatal("Type4 E104 select failed")
	}
	rApdu := emu.Respond([]byte{0x00, 0xB0, 0x00, 0x00, byte(len(urlMsg) + 2)})
	if len(rApdu) != len(urlMsg)+4 || !bytes.Equal(rApdu[2:len(rApdu)-2], urlMsg) {
		t.Fatalf("Type4 READ BINARY mismatch: %x", rApdu)
	}
}

// simCard models a virtual MIFARE Classic card (Gen1a, CUID, or UFUID) inside a simulated PN532.
type simCard struct {
	kind          string // "gen1a", "cuid", "ufuid"
	brickedBCC    bool
	ufuidSealed   bool
	blocks        [64][16]byte
	selected      bool
	authedSector  int
	magicStep1    bool
	magicUnlocked bool
	pendingWriteB int
	pendingLockE1 bool
}

func newSimCard(kind string, uid4Hex string) *simCard {
	c := &simCard{kind: kind, authedSector: -1, pendingWriteB: -1}
	b0, _ := BuildBlock0(uid4Hex, 0x08, "0400", "")
	copy(c.blocks[0][:], b0)
	tr, _ := ParseHexBytes("FFFFFFFFFFFFFF078069FFFFFFFFFFFF", 16)
	for i := 1; i < 64; i++ {
		if IsTrailerBlock(i) {
			copy(c.blocks[i][:], tr)
		}
	}
	return c
}

type mockPN532Transport struct {
	mu      sync.Mutex
	txBuf   []byte
	rxQueue []byte
	regs    map[uint16]byte
	card    *simCard
}

func newMockPN532(card *simCard) *mockPN532Transport {
	return &mockPN532Transport{
		regs: map[uint16]byte{
			regTxMode:     0x80,
			regRxMode:     0x80,
			regManualRCV:  0x00,
			regStatus2:    0x00,
			regControl:    0x00,
			regBitFraming: 0x00,
		},
		card: card,
	}
}

func (m *mockPN532Transport) Opener() serialx.Opener {
	return func(string, int) (serialx.Transport, error) { return m, nil }
}

func (m *mockPN532Transport) Flush() error                      { return nil }
func (m *mockPN532Transport) ResetBuffers() error               { return nil }
func (m *mockPN532Transport) SetReadTimeout(time.Duration) error { return nil }
func (m *mockPN532Transport) Close() error                      { return nil }

func (m *mockPN532Transport) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rxQueue) == 0 {
		return 0, errors.New("timeout")
	}
	n := copy(p, m.rxQueue)
	m.rxQueue = m.rxQueue[n:]
	return n, nil
}

func (m *mockPN532Transport) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.txBuf = append(m.txBuf, p...)
	for {
		kind, payload, err := DecodeFrame(&m.txBuf)
		if err != nil {
			return len(p), err
		}
		if kind == FrameNone {
			break
		}
		if kind == FrameAck {
			continue
		}
		if kind == FrameData && len(payload) >= 2 && payload[0] == 0xD4 {
			m.rxQueue = append(m.rxQueue, ACKFrame...)
			reply := m.handleCommand(payload[1], payload[2:])
			respPayload := append([]byte{0xD5, payload[1] + 1}, reply...)
			enc, _ := EncodeFrame(respPayload)
			m.rxQueue = append(m.rxQueue, enc...)
		}
	}
	return len(p), nil
}

func (m *mockPN532Transport) handleCommand(cmd byte, args []byte) []byte {
	c := m.card
	switch cmd {
	case cmdSAMConfiguration:
		return nil
	case cmdGetFirmwareVersion:
		return []byte{0x32, 0x01, 0x06, 0x07}
	case cmdReadRegister:
		addr := uint16(args[0])<<8 | uint16(args[1])
		return []byte{m.regs[addr]}
	case cmdWriteRegister:
		addr := uint16(args[0])<<8 | uint16(args[1])
		m.regs[addr] = args[2]
		return nil
	case cmdRFConfiguration:
		if len(args) >= 2 && args[0] == 0x01 && args[1] == 0x00 && c != nil {
			// RF Off resets card volatile states!
			c.selected = false
			c.authedSector = -1
			c.magicStep1 = false
			c.magicUnlocked = false
			c.pendingWriteB = -1
			c.pendingLockE1 = false
		}
		return nil
	case cmdInListPassiveTarget:
		if c == nil || c.brickedBCC {
			return []byte{0x00}
		}
		b0 := c.blocks[0]
		if (b0[0] ^ b0[1] ^ b0[2] ^ b0[3]) != b0[4] {
			c.brickedBCC = true
			return []byte{0x00}
		}
		c.selected = true
		c.authedSector = -1
		c.magicUnlocked = false
		return []byte{0x01, 0x01, b0[6], b0[7], b0[5], 0x04, b0[0], b0[1], b0[2], b0[3]}
	case cmdInDataExchange:
		if c == nil || !c.selected || len(args) < 2 {
			return []byte{0x01}
		}
		sub := args[1]
		switch sub {
		case 0x60, 0x61: // MC_AUTH_A / B
			blk := int(args[2])
			key := args[3:9]
			uid := args[9:13]
			if !bytes.Equal(uid, c.blocks[0][0:4]) {
				c.selected = false
				return []byte{0x14}
			}
			sec := blk / 4
			tr := c.blocks[sec*4+3]
			wantKey := tr[0:6]
			if sub == 0x61 {
				wantKey = tr[10:16]
			}
			if !bytes.Equal(key, wantKey) {
				c.selected = false
				c.authedSector = -1
				return []byte{0x14}
			}
			c.authedSector = sec
			return []byte{0x00}
		case 0x30: // MC_READ
			blk := int(args[2])
			if c.authedSector != blk/4 {
				return []byte{0x14}
			}
			out := append([]byte{0x00}, c.blocks[blk][:]...)
			if IsTrailerBlock(blk) {
				// Mask Key A as zeros on standard read, matching real MIFARE Classic hardware!
				for i := 1; i <= 6; i++ {
					out[i] = 0x00
				}
			}
			return out
		case 0xA0: // MC_WRITE
			blk := int(args[2])
			if c.authedSector != blk/4 || len(args) < 19 {
				return []byte{0x14}
			}
			if blk == 0 && c.kind != "cuid" {
				return []byte{0x01} // Standard/Gen1a/UFUID reject normal authenticated write to Block 0!
			}
			copy(c.blocks[blk][:], args[3:19])
			if blk == 0 {
				// Changing UID on CUID invalidates current anti-collision session until RF reset + re-select!
				c.selected = false
				c.authedSector = -1
			}
			return []byte{0x00}
		}
		return []byte{0x01}

	case cmdInCommunicateThru:
		if c == nil {
			return []byte{0x01}
		}
		// HALT (50 00 57 CD)
		if bytes.Equal(args, []byte{0x50, 0x00, 0x57, 0xCD}) {
			c.authedSector = -1
			return []byte{0x01}
		}
		hasBackdoor := (c.kind == "gen1a" || (c.kind == "ufuid" && !c.ufuidSealed))
		// 7-bit 0x40 wake
		if len(args) == 1 && args[0] == 0x40 && (m.regs[regBitFraming]&0x07) == 7 {
			if hasBackdoor {
				c.magicStep1 = true
				m.regs[regControl] = 0x04
				return []byte{0x00, 0x0A}
			}
			return []byte{0x01}
		}
		// 8-bit 0x43 WITH hardware parity enabled (regManualRCV bit 0x10 MUST be 0!)
		if len(args) == 1 && args[0] == 0x43 && (m.regs[regBitFraming]&0x07) == 0 && (m.regs[regManualRCV]&0x10) == 0 {
			if hasBackdoor && c.magicStep1 {
				c.magicUnlocked = true
				c.brickedBCC = false
				m.regs[regControl] = 0x04
				return []byte{0x00, 0x0A}
			}
			return []byte{0x01}
		}
		if c.magicUnlocked {
			if c.pendingWriteB >= 0 && len(args) == 18 && VerifyCRCA(args) {
				copy(c.blocks[c.pendingWriteB][:], args[:16])
				c.pendingWriteB = -1
				return []byte{0x00, 0x0A}
			}
			if c.pendingLockE1 && len(args) == 18 && VerifyCRCA(args) && args[0] == 0x85 && args[15] == 0x08 {
				c.pendingLockE1 = false
				if c.kind == "ufuid" {
					c.ufuidSealed = true
					c.magicUnlocked = false
					return []byte{0x00, 0x0A}
				}
				return []byte{0x01}
			}
			if len(args) == 4 && VerifyCRCA(args) {
				switch args[0] {
				case 0xA0:
					c.pendingWriteB = int(args[1])
					return []byte{0x00, 0x0A}
				case 0x30:
					raw := AppendCRCA(c.blocks[args[1]][:])
					return append([]byte{0x00}, raw...)
				case 0xE1:
					if c.kind == "ufuid" {
						c.pendingLockE1 = true
						return []byte{0x00, 0x0A}
					}
					return []byte{0x01}
				}
			}
		}
		return []byte{0x01}
	}
	return []byte{0x01}
}

func TestEndToEndGen1aRescueAndUFUIDLock(t *testing.T) {
	// 1. Test UFUID: Auto-detect -> Write Block 0 -> Permanent Lock -> Confirm backdoor disabled!
	ufuid := newSimCard("ufuid", "11223344")
	mock := newMockPN532(ufuid)
	r, err := Connect(mock.Opener(), "/dev/cu.usbserial-sim", 115200, &atomic.Bool{})
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer r.Close()

	card, err := r.ScanAndProbe()
	if err != nil || !card.Magic.Gen1aDirect {
		t.Fatalf("expected UFUID to report Gen1aDirect=true, got %+v, err=%v", card, err)
	}

	newB0, _ := BuildBlock0("A1B2C3D4", 0x08, "0400", "")
	res, err := r.WriteBlock0(WriteBlock0Options{
		Mode:           MagicAuto,
		ExpectedUID:    "11223344",
		Block0:         newB0,
		LockUFUIDAfter: true,
	})
	if err != nil {
		t.Fatalf("WriteBlock0 + LockUFUID failed: %v", err)
	}
	if res.NewUID != "A1B2C3D4" || !res.UFUIDLocked {
		t.Fatalf("unexpected WriteBlock0Result: %+v", res)
	}
	cardAfter, err := r.ScanAndProbe()
	if err != nil || cardAfter.Magic.Gen1aDirect {
		t.Fatalf("expected UFUID backdoor to be permanently sealed, got %+v, err=%v", cardAfter, err)
	}

	// 2. Test Gen1a Rescue on a bricked card (bad BCC -> SelectCard fails, Gen1aRescue restores it!)
	gen1a := newSimCard("gen1a", "55667788")
	gen1a.blocks[0][4] = 0xFF // Corrupt BCC!
	gen1a.brickedBCC = true
	mockRescue := newMockPN532(gen1a)
	r2, err := Connect(mockRescue.Opener(), "/dev/cu.usbserial-sim", 115200, &atomic.Bool{})
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()

	if _, err := r2.SelectCard(""); err == nil {
		t.Fatal("expected bricked card to fail normal SelectCard")
	}
	rescueB0, _ := BuildBlock0("CAFEBEEF", 0x08, "0400", "")
	res2, err := r2.WriteBlock0(WriteBlock0Options{
		Mode:   MagicGen1aRescue,
		Block0: rescueB0,
	})
	if err != nil || res2.NewUID != "CAFEBEEF" {
		t.Fatalf("Gen1aRescue failed: %+v, err=%v", res2, err)
	}
}

func TestEndToEndCUIDFullCloneAntiLockout(t *testing.T) {
	cuid := newSimCard("cuid", "01020304")
	mock := newMockPN532(cuid)
	r, err := Connect(mock.Opener(), "/dev/cu.usbserial-sim", 115200, &atomic.Bool{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Prepare a full clone document with a new UID ("778899AA"), custom data in Sector 0 & Sector 1,
	// AND a custom new Key A/B ("A0A1A2A3A4A5" / "B0B1B2B3B4B5") on ALL sector trailers including Sector 0!
	cloneDoc, err := NewBlankFactoryDocument(64, "778899AA")
	if err != nil {
		t.Fatal(err)
	}
	cloneDoc.Blocks[1] = "11111111222222223333333344444444"
	cloneDoc.Blocks[4] = "AABBCCDDEEFF00112233445566778899"
	for s := range 16 {
		tr := s*4 + 3
		cloneDoc.Blocks[tr] = "A0A1A2A3A4A5FF078069B0B1B2B3B4B5"
		cloneDoc.SetSectorKeys(s, SectorKeys{KeyA: "A0A1A2A3A4A5", KeyB: "B0B1B2B3B4B5"})
	}

	wres, err := r.WriteClassic(WriteClassicOptions{
		Doc:           cloneDoc,
		ExpectedUID:   "01020304",
		Keys:          []string{"FFFFFFFFFFFF"},
		IncludeBlock0: true,
		Block0Mode:    MagicAuto,
		WriteTrailers: true,
	}, nil)
	if err != nil {
		t.Fatalf("CUID full clone failed: %v", err)
	}
	if wres.WrittenBlocks != 64 || !wres.Block0Written || wres.Block0Mode != MagicCUID || wres.FinalUID != "778899AA" {
		t.Fatalf("unexpected CUID clone result: %+v", wres)
	}

	// Read back the cloned card using the new keys and verify 100% 64/64 block match!
	readBack, err := r.ReadClassic([]string{"A0A1A2A3A4A5", "B0B1B2B3B4B5"}, 64, false, nil)
	if err != nil {
		t.Fatalf("ReadClassic after CUID clone failed: %v", err)
	}
	diffs, summary := CompareDocuments(cloneDoc, readBack)
	if len(diffs) != 0 {
		t.Fatalf("expected 0 diffs after full CUID clone, got %s: %+v", summary, diffs)
	}
}

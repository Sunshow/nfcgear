package nfc

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// PCR532 125 kHz low-frequency MCU vendor handshake & read frames.
var (
	pcr532HandshakeTX = []byte{0x00, 0x00, 0xFF, 0x06, 0xFA, 0xD4, 0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A, 0x00, 0x00}
	pcr532ReadIDTX    = []byte{0x00, 0x00, 0xFF, 0x03, 0xFD, 0xD4, 0xAC, 0x00, 0x00, 0x00, 0x00}
	pcr532ReadHIDTX   = []byte{0x00, 0x00, 0xFF, 0x03, 0xFD, 0xD4, 0xAD, 0x00, 0x00, 0x00, 0x00}
)

// LowFreqTag holds a 125 kHz ID (EM4100) or HID Prox readout from a dual-frequency PCR532 reader.
type LowFreqTag struct {
	Protocol string `json:"protocol"` // "EM4100 / ID (125 kHz)" or "HID Prox (125 kHz)"
	RawHex   string `json:"rawHex"`
}

// ReadPCR532LowFreq queries the PCR532 onboard MCU for a 125 kHz EM4100 ID card (hid=false)
// or 125 kHz HID Prox card (hid=true). Afterwards it re-wakes PN532 SAM mode cleanly.
func (r *Reader) ReadPCR532LowFreq(hid bool) (LowFreqTag, error) {
	tr := r.Transport()
	if tr == nil {
		return LowFreqTag{}, errors.New("读卡器未连接")
	}
	defer func() {
		// Ensure PN532 returns to normal 13.56 MHz SAM state after MCU vendor frames.
		_, _ = tr.Write(WakePreamble)
		_ = tr.Flush()
		time.Sleep(40 * time.Millisecond)
		r.drainInput()
		_, _ = r.Command(cmdSAMConfiguration, []byte{0x01}, 1000*time.Millisecond)
	}()

	_ = tr.ResetBuffers()
	if _, err := tr.Write(pcr532HandshakeTX); err != nil {
		return LowFreqTag{}, fmt.Errorf("发送 PCR532 低频握手帧失败: %w", err)
	}
	_ = tr.Flush()

	hsReply, err := readVendorRaw(tr, 1000*time.Millisecond, r)
	if err != nil {
		return LowFreqTag{}, err
	}
	if !bytes.Contains(hsReply, []byte{0xD5, 0xA6}) {
		return LowFreqTag{}, errors.New("当前设备未响应 PCR532 低频扩展握手（普通单频 PN532 模块仅支持 13.56MHz IC/NFC 卡）")
	}

	req := pcr532ReadIDTX
	expectPrefix := []byte{0xD5, 0xAD, 0xAA}
	protoName := "EM4100 / ID (125 kHz)"
	if hid {
		req = pcr532ReadHIDTX
		expectPrefix = []byte{0xD5, 0xAE, 0xAA}
		protoName = "HID Prox (125 kHz)"
	}

	if _, err := tr.Write(req); err != nil {
		return LowFreqTag{}, err
	}
	_ = tr.Flush()

	raw, err := readVendorRaw(tr, 1500*time.Millisecond, r)
	if err != nil {
		return LowFreqTag{}, err
	}
	var parseBuf = append([]byte(nil), raw...)
	for {
		kind, payload, derr := DecodeFrame(&parseBuf)
		if derr != nil || kind == FrameNone {
			break
		}
		if kind == FrameData && len(payload) > 3 && bytes.Equal(payload[:3], expectPrefix) {
			return LowFreqTag{
				Protocol: protoName,
				RawHex:   FormatHexUpper(payload[3:]),
			}, nil
		}
	}
	return LowFreqTag{}, fmt.Errorf("未在 125kHz 感应区检测到 %s 卡片", protoName)
}

func readVendorRaw(tr interface {
	Read([]byte) (int, error)
}, timeout time.Duration, r *Reader) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	var out []byte
	var tmp [256]byte
	for time.Now().Before(deadline) {
		if err := r.CheckCancel(); err != nil {
			return nil, err
		}
		n, _ := tr.Read(tmp[:])
		if n > 0 {
			out = append(out, tmp[:n]...)
			if len(out) >= 14 && bytes.Count(out, []byte{0x00, 0x00, 0xFF}) >= 2 {
				return out, nil
			}
		}
	}
	return out, nil
}

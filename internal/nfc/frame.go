package nfc

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Standard PN532 HSU control frames (NXP UM0701-02 §6.2.1).
var (
	ACKFrame  = []byte{0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00}
	NACKFrame = []byte{0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00}
	// WakePreamble wakes PN532 / PCR532 from LowVbat sleep over High Speed UART.
	WakePreamble = []byte{0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
)

// FrameKind identifies a decoded PN532 frame.
type FrameKind int

const (
	FrameNone FrameKind = iota
	FrameAck
	FrameData
)

// EncodeFrame wraps a PN532 payload (starting with TFI 0xD4/0xD5) into a Normal
// (<255 bytes) or Extended (255..1024 bytes) UART information frame.
func EncodeFrame(payload []byte) ([]byte, error) {
	n := len(payload)
	if n == 0 || n > 1024 {
		return nil, fmt.Errorf("PN532 帧负载长度无效: %d", n)
	}
	out := make([]byte, 0, n+10)
	out = append(out, 0x00, 0x00, 0xFF)
	if n < 255 {
		ln := byte(n)
		out = append(out, ln, byte(0)-ln)
	} else {
		hi := byte(n >> 8)
		lo := byte(n)
		lcs := byte(0) - (hi + lo)
		out = append(out, 0xFF, 0xFF, hi, lo, lcs)
	}
	out = append(out, payload...)
	var sum byte
	for _, b := range payload {
		sum += b
	}
	dcs := byte(0) - sum
	out = append(out, dcs, 0x00)
	return out, nil
}

// DecodeFrame extracts the next complete ACK or Data frame from a streaming buffer.
// If more bytes are required, it returns (FrameNone, nil, nil) while keeping pending bytes.
func DecodeFrame(buf *[]byte) (FrameKind, []byte, error) {
	b := *buf
	idx := bytes.Index(b, []byte{0x00, 0x00, 0xFF})
	if idx < 0 {
		if len(b) > 2 {
			*buf = append(b[:0], b[len(b)-2:]...)
		}
		return FrameNone, nil, nil
	}
	if idx > 0 {
		b = b[idx:]
		*buf = b
	}
	if len(b) < 6 {
		return FrameNone, nil, nil
	}
	if bytes.Equal(b[:6], ACKFrame) {
		*buf = append([]byte(nil), b[6:]...)
		return FrameAck, nil, nil
	}
	if bytes.Equal(b[:6], NACKFrame) {
		*buf = append([]byte(nil), b[6:]...)
		return FrameNone, nil, errors.New("PN532 读卡器返回 NACK 帧")
	}

	var length int
	var start int
	if b[3] == 0xFF && b[4] == 0xFF {
		if len(b) < 8 {
			return FrameNone, nil, nil
		}
		if byte(b[5]+b[6]+b[7]) != 0 {
			*buf = append([]byte(nil), b[3:]...)
			return FrameNone, nil, errors.New("PN532 扩展帧长度校验 (LCS) 失败")
		}
		length = int(b[5])<<8 | int(b[6])
		start = 8
	} else {
		if byte(b[3]+b[4]) != 0 {
			*buf = append([]byte(nil), b[3:]...)
			return FrameNone, nil, errors.New("PN532 帧长度校验 (LCS) 失败")
		}
		length = int(b[3])
		start = 5
	}
	if length < 1 || length > 1024 {
		*buf = append([]byte(nil), b[3:]...)
		return FrameNone, nil, fmt.Errorf("PN532 响应帧长度越界: %d", length)
	}
	total := start + length + 2
	if len(b) < total {
		return FrameNone, nil, nil
	}
	var sum byte
	for _, x := range b[start : start+length+1] {
		sum += x
	}
	if sum != 0 || b[start+length+1] != 0x00 {
		*buf = append([]byte(nil), b[3:]...)
		return FrameNone, nil, errors.New("PN532 数据帧校验和 (DCS) 失败")
	}
	data := append([]byte(nil), b[start:start+length]...)
	*buf = append([]byte(nil), b[total:]...)
	return FrameData, data, nil
}

// CRCA computes the 2-byte ISO/IEC 14443-3 Type A CRC_A in on-air little-endian order.
func CRCA(data []byte) [2]byte {
	crc := uint16(0x6363)
	for _, b := range data {
		x := b ^ byte(crc)
		x ^= x << 4
		v := uint16(x)
		crc = (crc >> 8) ^ (v << 8) ^ (v << 3) ^ (v >> 4)
	}
	return [2]byte{byte(crc), byte(crc >> 8)}
}

// AppendCRCA returns a new slice with 2-byte ISO14443A CRC_A appended.
func AppendCRCA(data []byte) []byte {
	c := CRCA(data)
	out := make([]byte, len(data)+2)
	copy(out, data)
	out[len(data)] = c[0]
	out[len(data)+1] = c[1]
	return out
}

// VerifyCRCA checks that frame has at least 3 bytes and ends with a valid CRC_A.
func VerifyCRCA(frame []byte) bool {
	if len(frame) < 3 {
		return false
	}
	c := CRCA(frame[:len(frame)-2])
	return frame[len(frame)-2] == c[0] && frame[len(frame)-1] == c[1]
}

// OddParity returns 1 if b has an even number of set bits (so 8 bits + parity has odd 1s).
func OddParity(b byte) byte {
	x := b
	x ^= x >> 4
	x ^= x >> 2
	x ^= x >> 1
	return (^x) & 1
}

// CleanHex strips whitespace, colons, hyphens, and 0x prefixes and uppercases hex characters.
func CleanHex(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ':' || c == '-' || c == '_' {
			continue
		}
		if c == '0' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') {
			i++
			continue
		}
		if c >= 'a' && c <= 'f' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// ParseHexBytes decodes hex string s and enforces expectedLen bytes when expectedLen > 0.
func ParseHexBytes(s string, expectedLen int) ([]byte, error) {
	cleaned := CleanHex(s)
	if len(cleaned)%2 != 0 {
		return nil, fmt.Errorf("HEX 字符串长度必须为偶数（当前 %d 字符）", len(cleaned))
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("HEX 格式错误: %w", err)
	}
	if expectedLen > 0 && len(raw) != expectedLen {
		return nil, fmt.Errorf("HEX 长度应为 %d 字节 (%d 位字符)，实际为 %d 字节", expectedLen, expectedLen*2, len(raw))
	}
	return raw, nil
}

// FormatHexUpper encodes bytes as contiguous uppercase hex.
func FormatHexUpper(data []byte) string {
	return strings.ToUpper(hex.EncodeToString(data))
}

// FormatHexSpaced encodes bytes as space-separated uppercase hex pairs ("01 02 0A FF").
func FormatHexSpaced(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(data)*3 - 1)
	const digits = "0123456789ABCDEF"
	for i, v := range data {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(digits[v>>4])
		b.WriteByte(digits[v&0x0F])
	}
	return b.String()
}

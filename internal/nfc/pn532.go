package nfc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"nfcgear/internal/serialx"
)

// PN532 command opcodes (Host -> PN532 uses TFI = 0xD4, PN532 -> Host uses 0xD5, cmd+1).
const (
	cmdGetFirmwareVersion  = 0x02
	cmdReadRegister        = 0x06
	cmdWriteRegister       = 0x08
	cmdSAMConfiguration    = 0x14
	cmdRFConfiguration     = 0x32
	cmdInDataExchange      = 0x40
	cmdInCommunicateThru   = 0x42
	cmdInListPassiveTarget = 0x4A
	cmdTgGetData           = 0x86
	cmdTgInitAsTarget      = 0x8C
	cmdTgSetData           = 0x8E
)

// PN532 CIU register addresses for raw ISO14443A framing, CRC, parity, and Crypto1 control.
const (
	regTxMode     uint16 = 0x6302 // bit 7 (0x80): TxCRCEn
	regRxMode     uint16 = 0x6303 // bit 7 (0x80): RxCRCEn
	regManualRCV  uint16 = 0x630D // bit 4 (0x10): ParityDisable
	regStatus2    uint16 = 0x6338 // bit 3 (0x08): MFCrypto1On (mutable by hardware, never cache)
	regControl    uint16 = 0x633C // bits 2..0 (0x07): RxLastBits (read-only status, never cache)
	regBitFraming uint16 = 0x633D // bits 2..0 (0x07): TxLastBits
)

// ErrCanceled is returned when the user stops an in-flight hardware task.
var ErrCanceled = errors.New("操作已停止")

// ErrNoCard is returned when no ISO14443A tag responds in the 13.56 MHz RF field.
var ErrNoCard = errors.New("未检测到卡片，请将 IC/NFC 卡平放在读卡器 13.56MHz 感应区")

// Reader drives a PN532 / PCR532 reader over High Speed UART.
type Reader struct {
	transport serialx.Transport
	portPath  string
	baudRate  int
	buf       []byte
	cancel    *atomic.Bool
	target    byte
	card      *CardInfo
	firmware  FirmwareInfo
	regCache  map[uint16]byte
}

// Connect opens portPath via opener (defaults to serialx.Open if nil), wakes PN532 from
// LowVbat sleep, configures SAM & RF retries, and reads the controller firmware version.
func Connect(opener serialx.Opener, portPath string, baudRate int, cancel *atomic.Bool) (*Reader, error) {
	if opener == nil {
		opener = serialx.Open
	}
	if baudRate <= 0 {
		baudRate = 115200
	}
	if cancel == nil {
		cancel = &atomic.Bool{}
	}
	tr, err := opener(portPath, baudRate)
	if err != nil {
		return nil, err
	}
	r := &Reader{
		transport: tr,
		portPath:  portPath,
		baudRate:  baudRate,
		cancel:    cancel,
		target:    1,
		regCache:  make(map[uint16]byte, 8),
	}
	if err := r.initHardware(); err != nil {
		_ = tr.Close()
		return nil, err
	}
	return r, nil
}

func (r *Reader) initHardware() error {
	_ = r.transport.ResetBuffers()
	if _, err := r.transport.Write(WakePreamble); err != nil {
		return fmt.Errorf("发送 PN532 唤醒序列失败: %w", err)
	}
	_ = r.transport.Flush()
	time.Sleep(55 * time.Millisecond)

	// First attempt at SAMConfiguration (Normal Mode = 0x01).
	if _, err := r.Command(cmdSAMConfiguration, []byte{0x01}, 1200*time.Millisecond); err != nil {
		if errors.Is(err, ErrCanceled) {
			return err
		}
		// Fallback for sleepy PCR532 / CH340 boards: send combined wake + SAM burst and settle.
		_ = r.transport.ResetBuffers()
		r.buf = r.buf[:0]
		samFrame, _ := EncodeFrame([]byte{0xD4, cmdSAMConfiguration, 0x01})
		burst := append(append([]byte(nil), WakePreamble...), samFrame...)
		if _, werr := r.transport.Write(burst); werr != nil {
			return fmt.Errorf("重试唤醒 PN532 失败: %w", werr)
		}
		_ = r.transport.Flush()
		time.Sleep(200 * time.Millisecond)
		r.drainInput()
		if _, retryErr := r.Command(cmdSAMConfiguration, []byte{0x01}, 1800*time.Millisecond); retryErr != nil {
			return fmt.Errorf("未能与 PN532/PCR532 建立通信（请确认波特率 115200 及设备连接）: %w", retryErr)
		}
	}

	fw, err := r.ReadFirmware()
	if err != nil {
		return err
	}
	r.firmware = fw

	if err := r.StandardFraming(); err != nil {
		return err
	}
	// Configure passive activation retries so absent-card scans fail fast without hanging.
	if _, err := r.Command(cmdRFConfiguration, []byte{0x05, 0xFF, 0x01, 0x02}, 1500*time.Millisecond); err != nil {
		return err
	}
	return nil
}

func (r *Reader) drainInput() {
	_ = r.transport.SetReadTimeout(30 * time.Millisecond)
	var scratch [256]byte
	for range 4 {
		n, _ := r.transport.Read(scratch[:])
		if n == 0 {
			break
		}
	}
	_ = r.transport.SetReadTimeout(100 * time.Millisecond)
	r.buf = r.buf[:0]
}

// Close aborts any active PN532 command with an ACK frame and releases the serial port.
func (r *Reader) Close() error {
	if r == nil || r.transport == nil {
		return nil
	}
	_, _ = r.transport.Write(ACKFrame)
	_ = r.transport.Flush()
	return r.transport.Close()
}

// Firmware returns the cached controller firmware info.
func (r *Reader) Firmware() FirmwareInfo { return r.firmware }

// CurrentCard returns the most recently selected card, if any.
func (r *Reader) CurrentCard() *CardInfo {
	if r.card == nil {
		return nil
	}
	cp := *r.card
	return &cp
}

// CheckCancel returns ErrCanceled if cancellation was requested.
func (r *Reader) CheckCancel() error {
	if r.cancel != nil && r.cancel.Load() {
		return ErrCanceled
	}
	return nil
}

// Transport exposes the underlying serial transport for vendor-specific raw frames (e.g. PCR532 125kHz).
func (r *Reader) Transport() serialx.Transport {
	return r.transport
}

// Command sends a host-to-PN532 command (0xD4, cmd, args...), awaits ACK, and returns
// the response payload after (0xD5, cmd+1).
func (r *Reader) Command(cmd byte, args []byte, timeout time.Duration) ([]byte, error) {
	if err := r.CheckCancel(); err != nil {
		return nil, err
	}
	payload := make([]byte, 2+len(args))
	payload[0] = 0xD4
	payload[1] = cmd
	copy(payload[2:], args)

	frame, err := EncodeFrame(payload)
	if err != nil {
		return nil, err
	}
	if _, err := r.transport.Write(frame); err != nil {
		return nil, fmt.Errorf("串口写入失败: %w", err)
	}
	_ = r.transport.Flush()

	deadline := time.Now().Add(timeout)
	acked := false
	var tmp [512]byte

	for {
		if err := r.CheckCancel(); err != nil {
			_, _ = r.transport.Write(ACKFrame)
			return nil, err
		}
		for {
			kind, data, derr := DecodeFrame(&r.buf)
			if derr != nil {
				return nil, derr
			}
			if kind == FrameNone {
				break
			}
			if kind == FrameAck {
				acked = true
				continue
			}
			if kind == FrameData {
				if !acked {
					return nil, errors.New("PN532 响应异常：未收到 ACK 确认帧")
				}
				if len(data) < 2 || data[0] != 0xD5 || data[1] != cmd+1 {
					return nil, fmt.Errorf("PN532 响应指令不匹配: 期望 D5 %02X，收到 %s", cmd+1, FormatHexSpaced(data))
				}
				return data[2:], nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("PN532 指令 0x%02X 响应超时", cmd)
		}
		n, rerr := r.transport.Read(tmp[:])
		if n > 0 {
			r.buf = append(r.buf, tmp[:n]...)
			continue
		}
		if rerr != nil {
			if isTimeoutErr(rerr) {
				continue
			}
			return nil, fmt.Errorf("串口读取失败: %w", rerr)
		}
	}
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.EOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") || strings.Contains(msg, "interrupted")
}

// ReadFirmware queries GetFirmwareVersion (0x02).
func (r *Reader) ReadFirmware() (FirmwareInfo, error) {
	d, err := r.Command(cmdGetFirmwareVersion, nil, 1500*time.Millisecond)
	if err != nil {
		return FirmwareInfo{}, err
	}
	if len(d) < 4 {
		return FirmwareInfo{}, fmt.Errorf("PN532 固件版本响应长度异常: %d", len(d))
	}
	return FirmwareInfo{
		IC:       d[0],
		Ver:      d[1],
		Rev:      d[2],
		Support:  d[3],
		PortPath: r.portPath,
		BaudRate: r.baudRate,
	}, nil
}

// ReadRegister reads one PN532 CIU/SFR register (0x06).
func (r *Reader) ReadRegister(addr uint16) (byte, error) {
	args := []byte{byte(addr >> 8), byte(addr)}
	d, err := r.Command(cmdReadRegister, args, 1500*time.Millisecond)
	if err != nil {
		return 0, err
	}
	if len(d) != 1 {
		return 0, fmt.Errorf("读取寄存器 0x%04X 响应长度错误: %d", addr, len(d))
	}
	if addr != regStatus2 && addr != regControl {
		r.regCache[addr] = d[0]
	}
	return d[0], nil
}

// WriteRegister writes one PN532 CIU/SFR register (0x08).
func (r *Reader) WriteRegister(addr uint16, val byte) error {
	args := []byte{byte(addr >> 8), byte(addr), val}
	d, err := r.Command(cmdWriteRegister, args, 1500*time.Millisecond)
	if err != nil {
		return err
	}
	if len(d) != 0 {
		return fmt.Errorf("写入寄存器 0x%04X 返回非空状态: %s", addr, FormatHexSpaced(d))
	}
	if addr != regStatus2 && addr != regControl {
		r.regCache[addr] = val
	}
	return nil
}

// ModifyRegister updates only masked bits of register addr, avoiding redundant UART round-trips.
func (r *Reader) ModifyRegister(addr uint16, mask, value byte) error {
	var old byte
	var ok bool
	if addr != regStatus2 && addr != regControl {
		old, ok = r.regCache[addr]
	}
	if !ok {
		var err error
		old, err = r.ReadRegister(addr)
		if err != nil {
			return err
		}
	}
	next := (old &^ mask) | (value & mask)
	if next != old {
		return r.WriteRegister(addr, next)
	}
	return nil
}

// StandardFraming restores normal ISO14443A 106kbps CRC + hardware odd parity + full-byte framing
// and clears any active hardware MFCrypto1 stream cipher state.
func (r *Reader) StandardFraming() error {
	if err := r.ModifyRegister(regTxMode, 0x80, 0x80); err != nil {
		return err
	}
	if err := r.ModifyRegister(regRxMode, 0x80, 0x80); err != nil {
		return err
	}
	if err := r.ModifyRegister(regManualRCV, 0x10, 0x00); err != nil {
		return err
	}
	if err := r.ModifyRegister(regBitFraming, 0x07, 0x00); err != nil {
		return err
	}
	return r.ModifyRegister(regStatus2, 0x08, 0x00)
}

// ResetRFField briefly turns the 13.56 MHz RF carrier off and back on so cards exit HALT/AUTH/Magic states.
func (r *Reader) ResetRFField(offDelay time.Duration) error {
	if offDelay <= 0 {
		offDelay = 15 * time.Millisecond
	}
	if _, err := r.Command(cmdRFConfiguration, []byte{0x01, 0x00}, 1500*time.Millisecond); err != nil {
		return err
	}
	time.Sleep(offDelay)
	if _, err := r.Command(cmdRFConfiguration, []byte{0x01, 0x01}, 1500*time.Millisecond); err != nil {
		return err
	}
	time.Sleep(10 * time.Millisecond)
	r.regCache = make(map[uint16]byte, 8)
	return nil
}

// SelectCard resets the RF field and runs InListPassiveTarget (106 kbps ISO14443A).
// If expectedUID != "", it verifies the detected card UID matches expectedUID (case-insensitive).
func (r *Reader) SelectCard(expectedUID string) (CardInfo, error) {
	if err := r.ResetRFField(15 * time.Millisecond); err != nil {
		return CardInfo{}, err
	}
	data, err := r.Command(cmdInListPassiveTarget, []byte{0x01, 0x00}, 2000*time.Millisecond)
	if err != nil {
		return CardInfo{}, err
	}
	r.regCache = make(map[uint16]byte, 8)
	card, targetID, err := ParsePassiveTarget(data)
	if err != nil {
		return CardInfo{}, err
	}
	if expectedUID != "" && !strings.EqualFold(CleanHex(expectedUID), card.UID) {
		return CardInfo{}, fmt.Errorf("感应区卡片已变化：期望 UID %s，实际检测到 %s", CleanHex(expectedUID), card.UID)
	}
	r.target = targetID
	r.card = &card
	return card, nil
}

// PollPassiveCard performs a lightweight ISO14443A passive target poll without cycling
// the 13.56 MHz RF carrier off and on, keeping the field steady for continuous card arrival detection.
func (r *Reader) PollPassiveCard() (CardInfo, error) {
	if err := r.StandardFraming(); err != nil {
		return CardInfo{}, err
	}
	data, err := r.Command(cmdInListPassiveTarget, []byte{0x01, 0x00}, 1500*time.Millisecond)
	if err != nil {
		return CardInfo{}, err
	}
	r.regCache = make(map[uint16]byte, 8)
	card, targetID, err := ParsePassiveTarget(data)
	if err != nil {
		return CardInfo{}, err
	}
	r.target = targetID
	r.card = &card
	return card, nil
}

// ParsePassiveTarget parses the response of InListPassiveTarget (0x4A).
func ParsePassiveTarget(data []byte) (CardInfo, byte, error) {
	if len(data) == 0 || data[0] == 0 {
		return CardInfo{}, 0, ErrNoCard
	}
	if len(data) < 6 || data[0] != 1 {
		return CardInfo{}, 0, fmt.Errorf("识卡响应格式异常: %s", FormatHexSpaced(data))
	}
	targetID := data[1]
	atqa := data[2:4]
	sak := data[4]
	uidLen := int(data[5])
	if (uidLen != 4 && uidLen != 7 && uidLen != 10) || len(data) < 6+uidLen {
		return CardInfo{}, 0, fmt.Errorf("不支持的卡片 UID 长度 (%d): %s", uidLen, FormatHexSpaced(data))
	}
	uid := data[6 : 6+uidLen]
	return ClassifyCard(uid, atqa, sak), targetID, nil
}

// Exchange runs InDataExchange (0x40) against the currently selected target.
func (r *Reader) Exchange(data []byte) ([]byte, error) {
	args := make([]byte, 1+len(data))
	args[0] = r.target
	copy(args[1:], data)
	resp, err := r.Command(cmdInDataExchange, args, 2500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 {
		return nil, errors.New("卡片交互响应为空")
	}
	status := resp[0] & 0x3F
	if status != 0x00 {
		return nil, fmt.Errorf("卡片操作失败 (PN532 状态码 0x%02X)", resp[0])
	}
	return resp[1:], nil
}

// SendHalt sends ISO14443A HLTA + CRC_A (50 00 57 CD) via InCommunicateThru.
// Compliant tags enter HALT silently without responding, so RF timeout (0x01) is expected and ignored.
func (r *Reader) SendHalt() error {
	if err := r.ModifyRegister(regTxMode, 0x80, 0x00); err != nil {
		return err
	}
	if err := r.ModifyRegister(regRxMode, 0x80, 0x00); err != nil {
		return err
	}
	if err := r.ModifyRegister(regManualRCV, 0x10, 0x00); err != nil {
		return err
	}
	if err := r.ModifyRegister(regBitFraming, 0x07, 0x00); err != nil {
		return err
	}
	_, _ = r.Command(cmdInCommunicateThru, []byte{0x50, 0x00, 0x57, 0xCD}, 400*time.Millisecond)
	return nil
}

// RawShort7Bit transmits a 7-bit short command (such as REQA 0x26, WUPA 0x52, Magic 0x40 or 0x20)
// with CRC disabled and hardware parity disabled, returning the raw InCommunicateThru reply [status, ...].
func (r *Reader) RawShort7Bit(cmd7 byte) ([]byte, error) {
	if err := r.ModifyRegister(regTxMode, 0x80, 0x00); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regRxMode, 0x80, 0x00); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regManualRCV, 0x10, 0x10); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regBitFraming, 0x07, 0x07); err != nil {
		return nil, err
	}
	return r.Command(cmdInCommunicateThru, []byte{cmd7}, 800*time.Millisecond)
}

// RawByteNoCRCWithParity transmits a full 8-bit command WITH hardware odd parity enabled (9 bits on air)
// and CRC disabled. This is required for the second Magic wake-up byte (0x43 or 0x23) and 4-bit ACK replies.
func (r *Reader) RawByteNoCRCWithParity(b byte) ([]byte, error) {
	return r.RawNoCRC([]byte{b})
}

// RawNoCRC transmits full bytes with hardware odd parity enabled and hardware Tx/Rx CRC disabled,
// returning the raw InCommunicateThru response [status, payload...] without treating non-zero status as fatal.
func (r *Reader) RawNoCRC(data []byte) ([]byte, error) {
	if err := r.ModifyRegister(regTxMode, 0x80, 0x00); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regRxMode, 0x80, 0x00); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regManualRCV, 0x10, 0x00); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regBitFraming, 0x07, 0x00); err != nil {
		return nil, err
	}
	return r.Command(cmdInCommunicateThru, data, 1500*time.Millisecond)
}

// RawBytes exchanges full ISO14443A bytes via InCommunicateThru with hardware parity ON and optional CRC.
func (r *Reader) RawBytes(data []byte, crc bool) ([]byte, error) {
	crcBit := byte(0x00)
	if crc {
		crcBit = 0x80
	}
	if err := r.ModifyRegister(regTxMode, 0x80, crcBit); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regRxMode, 0x80, crcBit); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regManualRCV, 0x10, 0x00); err != nil {
		return nil, err
	}
	if err := r.ModifyRegister(regBitFraming, 0x07, 0x00); err != nil {
		return nil, err
	}
	resp, err := r.Command(cmdInCommunicateThru, data, 2500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 || resp[0] != 0x00 {
		return nil, fmt.Errorf("原始射频交换失败: %s", FormatHexSpaced(resp))
	}
	return resp[1:], nil
}

// RawParity transmits host-encrypted bytes + explicit parity bits packed in on-air LSB-first 9-bit frames,
// returning unpacked response bytes, response parity bits, total received bit count, and PN532 RF status.
func (r *Reader) RawParity(data, parity []byte) (rxData []byte, rxParity []byte, rxBits int, status byte, err error) {
	if len(data) == 0 || len(data) > 64 || len(data) != len(parity) {
		return nil, nil, 0, 0, fmt.Errorf("原始奇偶位帧长度无效: data=%d parity=%d", len(data), len(parity))
	}
	totalTxBits := len(data) * 9
	packed := make([]byte, (totalTxBits+7)/8)
	for i, b := range data {
		for bit := range 9 {
			var v byte
			if bit == 8 {
				v = parity[i] & 1
			} else {
				v = (b >> bit) & 1
			}
			pos := i*9 + bit
			packed[pos/8] |= v << (pos % 8)
		}
	}

	if err := r.ModifyRegister(regTxMode, 0x80, 0x00); err != nil {
		return nil, nil, 0, 0, err
	}
	if err := r.ModifyRegister(regRxMode, 0x80, 0x00); err != nil {
		return nil, nil, 0, 0, err
	}
	if err := r.ModifyRegister(regManualRCV, 0x10, 0x10); err != nil {
		return nil, nil, 0, 0, err
	}
	if err := r.ModifyRegister(regBitFraming, 0x07, byte(totalTxBits%8)); err != nil {
		return nil, nil, 0, 0, err
	}

	resp, err := r.Command(cmdInCommunicateThru, packed, 2000*time.Millisecond)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	if len(resp) == 0 {
		return nil, nil, 0, 0xFF, errors.New("带奇偶位射频交换响应为空")
	}
	status = resp[0]
	if status != 0x00 || len(resp) < 2 {
		return nil, nil, 0, status, nil
	}

	ctrl, err := r.ReadRegister(regControl)
	if err != nil {
		return nil, nil, 0, status, err
	}
	tail := int(ctrl & 0x07)
	raw := resp[1:]
	if tail == 0 {
		rxBits = len(raw) * 8
	} else {
		rxBits = (len(raw)-1)*8 + tail
	}

	// 4-bit encrypted ACK/NACK nibble (e.g. Darkside encrypted NACK or encrypted write ACK).
	if rxBits == 4 {
		return []byte{raw[0] & 0x0F}, nil, 4, 0x00, nil
	}
	if rxBits%9 != 0 {
		return raw, nil, rxBits, 0x00, fmt.Errorf("收到非对齐奇偶位比特流: %d bits", rxBits)
	}

	nBytes := rxBits / 9
	rxData = make([]byte, nBytes)
	rxParity = make([]byte, nBytes)
	for i := range nBytes {
		for bit := range 9 {
			pos := i*9 + bit
			v := (raw[pos/8] >> (pos % 8)) & 1
			if bit == 8 {
				rxParity[i] = v
			} else {
				rxData[i] |= v << bit
			}
		}
	}
	return rxData, rxParity, rxBits, 0x00, nil
}

// IsMagicACK reports whether a raw InCommunicateThru response is a 4-bit 0x0A MIFARE/NTAG ACK.
func IsMagicACK(reply []byte) bool {
	return len(reply) >= 2 && reply[0] == 0x00 && (reply[1]&0x0F) == 0x0A
}

// AuthBlock authenticates a MIFARE Classic block with Key A ("A") or Key B ("B") using hardware Crypto1.
func (r *Reader) AuthBlock(block int, keyType string, keyHex string) error {
	if block < 0 || block >= 256 {
		return fmt.Errorf("认证块号越界: %d", block)
	}
	if r.card == nil {
		return errors.New("认证前请先执行识卡")
	}
	authUID, err := r.card.AuthUID()
	if err != nil {
		return err
	}
	keyBytes, err := ParseHexBytes(keyHex, 6)
	if err != nil {
		return fmt.Errorf("密钥格式错误: %w", err)
	}
	cmd := byte(0x60)
	if strings.EqualFold(keyType, "B") {
		cmd = 0x61
	}
	req := make([]byte, 12)
	req[0] = cmd
	req[1] = byte(block)
	copy(req[2:8], keyBytes)
	copy(req[8:12], authUID[:])
	_, err = r.Exchange(req)
	return err
}

// ReadBlock reads 16 bytes from MIFARE Classic block or 4 pages (16 bytes) from NTAG/Ultralight page.
func (r *Reader) ReadBlock(block int) ([]byte, error) {
	if block < 0 || block >= 256 {
		return nil, fmt.Errorf("读取块号越界: %d", block)
	}
	d, err := r.Exchange([]byte{0x30, byte(block)})
	if err != nil {
		return nil, err
	}
	if len(d) != 16 {
		return nil, fmt.Errorf("块 %d 读取长度异常: %d", block, len(d))
	}
	return d, nil
}

// WriteBlockStandard writes 16 bytes to a MIFARE Classic block via standard InDataExchange (0xA0).
func (r *Reader) WriteBlockStandard(block int, data16 []byte) error {
	if block < 0 || block >= 256 {
		return fmt.Errorf("写入块号越界: %d", block)
	}
	if len(data16) != 16 {
		return fmt.Errorf("写入块数据必须为 16 字节，实际 %d 字节", len(data16))
	}
	req := make([]byte, 18)
	req[0] = 0xA0
	req[1] = byte(block)
	copy(req[2:], data16)
	_, err := r.Exchange(req)
	return err
}

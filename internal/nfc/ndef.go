package nfc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NDEFKind enumerates supported high-level NDEF record templates.
type NDEFKind string

const (
	NDEFKindURL     NDEFKind = "url"
	NDEFKindText    NDEFKind = "text"
	NDEFKindPhone   NDEFKind = "phone"
	NDEFKindWiFi    NDEFKind = "wifi"
	NDEFKindVCard   NDEFKind = "vcard"
	NDEFKindAndroid NDEFKind = "android"
)

// NDEFParsedRecord describes a decoded NDEF record for human inspection.
type NDEFParsedRecord struct {
	TNF     byte   `json:"tnf"`
	Type    string `json:"type"`
	Summary string `json:"summary"`
	Detail  string `json:"detail"`
}

// BuildNDEFRecord constructs a single-record NDEF message (MB=1, ME=1).
func BuildNDEFRecord(tnf byte, recType []byte, payload []byte) ([]byte, error) {
	if len(recType) > 255 {
		return nil, errors.New("NDEF Type 长度超过 255 字节")
	}
	short := len(payload) < 256
	hdr := byte(0x80 | 0x40 | (tnf & 0x07)) // MB | ME | TNF
	if short {
		hdr |= 0x10 // SR
	}
	var out bytes.Buffer
	out.WriteByte(hdr)
	out.WriteByte(byte(len(recType)))
	if short {
		out.WriteByte(byte(len(payload)))
	} else {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
		out.Write(lenBuf[:])
	}
	out.Write(recType)
	out.Write(payload)
	return out.Bytes(), nil
}

var uriPrefixes = []struct {
	code   byte
	prefix string
}{
	{0x04, "https://www."},
	{0x03, "http://www."},
	{0x02, "https://"},
	{0x01, "http://"},
	{0x05, "tel:"},
	{0x06, "mailto:"},
}

// EncodeNDEFText creates a Well-Known Text ("T") NDEF message.
func EncodeNDEFText(lang, text string) ([]byte, error) {
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("NDEF 文本内容不能为空")
	}
	if lang == "" {
		lang = "zh"
	}
	if len(lang) > 31 {
		lang = lang[:31]
	}
	payload := make([]byte, 1+len(lang)+len(text))
	payload[0] = byte(len(lang)) // UTF-8
	copy(payload[1:], lang)
	copy(payload[1+len(lang):], text)
	return BuildNDEFRecord(0x01, []byte("T"), payload)
}

// EncodeNDEFURL creates a Well-Known URI ("U") NDEF message using standard prefix compression.
func EncodeNDEFURL(rawURL string) ([]byte, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("URL 不能为空")
	}
	code := byte(0x00)
	rest := rawURL
	for _, p := range uriPrefixes {
		if strings.HasPrefix(strings.ToLower(rawURL), p.prefix) {
			code = p.code
			rest = rawURL[len(p.prefix):]
			break
		}
	}
	payload := append([]byte{code}, []byte(rest)...)
	return BuildNDEFRecord(0x01, []byte("U"), payload)
}

// EncodeNDEFPhone creates a "tel:" URI NDEF message.
func EncodeNDEFPhone(phone string) ([]byte, error) {
	phone = strings.TrimSpace(phone)
	if phone == "" {
		return nil, errors.New("电话号码不能为空")
	}
	phone = strings.TrimPrefix(strings.ToLower(phone), "tel:")
	payload := append([]byte{0x05}, []byte(phone)...)
	return BuildNDEFRecord(0x01, []byte("U"), payload)
}

// EncodeNDEFVCard creates a MIME "text/vcard" NDEF message.
func EncodeNDEFVCard(name, org, phone, email string) ([]byte, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("名片姓名不能为空")
	}
	var sb strings.Builder
	sb.WriteString("BEGIN:VCARD\r\nVERSION:3.0\r\n")
	fmt.Fprintf(&sb, "FN:%s\r\n", name)
	if strings.TrimSpace(org) != "" {
		fmt.Fprintf(&sb, "ORG:%s\r\n", strings.TrimSpace(org))
	}
	if strings.TrimSpace(phone) != "" {
		fmt.Fprintf(&sb, "TEL:%s\r\n", strings.TrimSpace(phone))
	}
	if strings.TrimSpace(email) != "" {
		fmt.Fprintf(&sb, "EMAIL:%s\r\n", strings.TrimSpace(email))
	}
	sb.WriteString("END:VCARD\r\n")
	return BuildNDEFRecord(0x02, []byte("text/vcard"), []byte(sb.String()))
}

// EncodeNDEFAndroidApp creates an Android Application Record (AAR) NDEF message.
func EncodeNDEFAndroidApp(pkg string) ([]byte, error) {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return nil, errors.New("Android 应用包名不能为空")
	}
	return BuildNDEFRecord(0x04, []byte("android.com:pkg"), []byte(pkg))
}

// EncodeNDEFWiFi creates a Wi-Fi Simple Configuration (application/vnd.wfa.wsc) NDEF message.
func EncodeNDEFWiFi(ssid, password string, openNetwork bool) ([]byte, error) {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" {
		return nil, errors.New("Wi-Fi 名称 (SSID) 不能为空")
	}
	var cred bytes.Buffer
	writeWSC := func(buf *bytes.Buffer, tag uint16, val []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], tag)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
		buf.Write(hdr[:])
		buf.Write(val)
	}
	authType := []byte{0x00, 0x20} // WPA2-PSK
	encType := []byte{0x00, 0x08}  // AES
	if openNetwork || password == "" {
		authType = []byte{0x00, 0x01} // Open
		encType = []byte{0x00, 0x01}  // None
	}
	writeWSC(&cred, 0x1026, []byte{0x01})         // Network Index
	writeWSC(&cred, 0x1045, []byte(ssid))         // SSID
	writeWSC(&cred, 0x1003, authType)             // Auth Type
	writeWSC(&cred, 0x100F, encType)              // Encryption Type
	writeWSC(&cred, 0x1027, []byte(password))     // Network Key
	writeWSC(&cred, 0x1020, bytes.Repeat([]byte{0xFF}, 6)) // Broadcast MAC

	var root bytes.Buffer
	writeWSC(&root, 0x100E, cred.Bytes())
	writeWSC(&root, 0x1049, []byte{0x00, 0x37, 0x2A, 0x00, 0x01, 0x20}) // WFA Vendor Extension v2.0
	return BuildNDEFRecord(0x02, []byte("application/vnd.wfa.wsc"), root.Bytes())
}

// WrapType2TLV wraps an NDEF message into an NFC Forum Type 2 Tag TLV block (0x03 <len> <msg> 0xFE).
func WrapType2TLV(ndefMsg []byte) ([]byte, error) {
	n := len(ndefMsg)
	if n == 0 || n > 0xFFFE {
		return nil, fmt.Errorf("NDEF 消息长度无效: %d", n)
	}
	var out bytes.Buffer
	out.WriteByte(0x03)
	if n < 255 {
		out.WriteByte(byte(n))
	} else {
		out.WriteByte(0xFF)
		out.WriteByte(byte(n >> 8))
		out.WriteByte(byte(n))
	}
	out.Write(ndefMsg)
	out.WriteByte(0xFE)
	return out.Bytes(), nil
}

// ParseNDEFFromType2 extracts and decodes NDEF records from NTAG user memory TLV bytes.
func ParseNDEFFromType2(userArea []byte) ([]NDEFParsedRecord, error) {
	i := 0
	for i < len(userArea) {
		tag := userArea[i]
		i++
		if tag == 0x00 {
			continue
		}
		if tag == 0xFE {
			break
		}
		if i >= len(userArea) {
			break
		}
		var length int
		if userArea[i] == 0xFF {
			if i+2 >= len(userArea) {
				return nil, errors.New("TLV 扩展长度截断")
			}
			length = int(userArea[i+1])<<8 | int(userArea[i+2])
			i += 3
		} else {
			length = int(userArea[i])
			i++
		}
		if i+length > len(userArea) {
			length = len(userArea) - i
		}
		if tag == 0x03 {
			return ParseNDEFMessage(userArea[i : i+length])
		}
		i += length
	}
	return nil, nil
}

// ParseNDEFMessage parses raw NDEF records into readable summaries.
func ParseNDEFMessage(msg []byte) ([]NDEFParsedRecord, error) {
	var records []NDEFParsedRecord
	i := 0
	for i < len(msg) {
		hdr := msg[i]
		i++
		sr := (hdr & 0x10) != 0
		il := (hdr & 0x08) != 0
		me := (hdr & 0x40) != 0
		tnf := hdr & 0x07
		if i >= len(msg) {
			return records, errors.New("NDEF 记录头截断")
		}
		typeLen := int(msg[i])
		i++
		var payloadLen int
		if sr {
			if i >= len(msg) {
				return records, errors.New("NDEF SR 长度截断")
			}
			payloadLen = int(msg[i])
			i++
		} else {
			if i+4 > len(msg) {
				return records, errors.New("NDEF 长度字段截断")
			}
			payloadLen = int(binary.BigEndian.Uint32(msg[i : i+4]))
			i += 4
		}
		idLen := 0
		if il {
			if i >= len(msg) {
				return records, errors.New("NDEF ID 长度截断")
			}
			idLen = int(msg[i])
			i++
		}
		if i+typeLen+idLen+payloadLen > len(msg) {
			return records, errors.New("NDEF 记录负载超出边界")
		}
		recType := string(msg[i : i+typeLen])
		i += typeLen + idLen
		payload := msg[i : i+payloadLen]
		i += payloadLen

		rec := NDEFParsedRecord{
			TNF:  tnf,
			Type: recType,
		}
		switch {
		case tnf == 0x01 && recType == "U" && len(payload) >= 1:
			prefix := ""
			for _, p := range uriPrefixes {
				if p.code == payload[0] {
					prefix = p.prefix
					break
				}
			}
			full := prefix + string(payload[1:])
			rec.Summary = "网址 / URI"
			rec.Detail = full
		case tnf == 0x01 && recType == "T" && len(payload) >= 1:
			langLen := int(payload[0] & 0x3F)
			if 1+langLen <= len(payload) {
				lang := string(payload[1 : 1+langLen])
				txt := string(payload[1+langLen:])
				rec.Summary = fmt.Sprintf("文本 (%s)", lang)
				rec.Detail = txt
			}
		case tnf == 0x02 && recType == "application/vnd.wfa.wsc":
			rec.Summary = "Wi-Fi 配网记录"
			rec.Detail = fmt.Sprintf("%d 字节 WSC 配置", len(payload))
		case tnf == 0x02 && strings.EqualFold(recType, "text/vcard"):
			rec.Summary = "电子名片 (vCard)"
			rec.Detail = strings.TrimSpace(string(payload))
		case tnf == 0x04 && recType == "android.com:pkg":
			rec.Summary = "Android 应用启动记录"
			rec.Detail = string(payload)
		default:
			rec.Summary = fmt.Sprintf("TNF %d · %s", tnf, recType)
			rec.Detail = FormatHexSpaced(payload)
		}
		records = append(records, rec)
		if me {
			break
		}
	}
	return records, nil
}

// Type4Emulator implements an ISO14443-4 NFC Forum Type 4 read-only NDEF tag APDU responder.
type Type4Emulator struct {
	ccFile   []byte
	ndefFile []byte
	selected uint16 // 0xE103 (CC) or 0xE104 (NDEF)
}

// NewType4Emulator builds an NFC Forum Type 4 Tag state machine serving ndefMsg.
func NewType4Emulator(ndefMsg []byte) (*Type4Emulator, error) {
	if len(ndefMsg) == 0 || len(ndefMsg) > 0xFFFD {
		return nil, fmt.Errorf("Type 4 NDEF 消息长度无效: %d", len(ndefMsg))
	}
	cc := []byte{
		0x00, 0x0F, // CCLEN = 15
		0x20,       // Mapping Version 2.0
		0x00, 0xFF, // MLe = 255
		0x00, 0xFF, // MLc = 255
		0x04, 0x06, // NDEF File Control TLV
		0xE1, 0x04, // File ID = E104
		0xFF, 0xFE, // Max NDEF size
		0x00,       // Read access: free
		0xFF,       // Write access: read-only
	}
	ndefFile := make([]byte, 2+len(ndefMsg))
	binary.BigEndian.PutUint16(ndefFile[0:2], uint16(len(ndefMsg)))
	copy(ndefFile[2:], ndefMsg)
	return &Type4Emulator{ccFile: cc, ndefFile: ndefFile}, nil
}

// Respond processes one ISO 7816-4 APDU from a phone / reader and returns the R-APDU.
func (e *Type4Emulator) Respond(apdu []byte) []byte {
	if len(apdu) < 4 || apdu[0] != 0x00 {
		return []byte{0x6E, 0x00}
	}
	ins, p1, p2 := apdu[1], apdu[2], apdu[3]
	switch ins {
	case 0xA4: // SELECT
		if len(apdu) < 5 {
			return []byte{0x67, 0x00}
		}
		lc := int(apdu[4])
		if len(apdu) < 5+lc {
			return []byte{0x67, 0x00}
		}
		data := apdu[5 : 5+lc]
		// Select NDEF Tag Application AID (D2760000850101 or D2760000850100)
		if p1 == 0x04 && (bytes.Equal(data, []byte{0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01}) ||
			bytes.Equal(data, []byte{0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00})) {
			e.selected = 0
			return []byte{0x90, 0x00}
		}
		if p1 == 0x00 && lc == 2 {
			fid := binary.BigEndian.Uint16(data)
			if fid == 0xE103 || fid == 0xE104 {
				e.selected = fid
				return []byte{0x90, 0x00}
			}
		}
		return []byte{0x6A, 0x82}

	case 0xB0: // READ BINARY
		var file []byte
		switch e.selected {
		case 0xE103:
			file = e.ccFile
		case 0xE104:
			file = e.ndefFile
		default:
			return []byte{0x69, 0x86}
		}
		offset := int(p1)<<8 | int(p2)
		if offset > len(file) {
			return []byte{0x6B, 0x00}
		}
		le := 0
		if len(apdu) >= 5 {
			le = int(apdu[4])
		}
		if le == 0 {
			le = min(255, len(file)-offset)
		}
		end := min(offset+le, len(file))
		resp := make([]byte, end-offset+2)
		copy(resp, file[offset:end])
		resp[len(resp)-2] = 0x90
		resp[len(resp)-1] = 0x00
		return resp

	case 0xD6: // UPDATE BINARY (read-only)
		return []byte{0x69, 0x82}

	default:
		return []byte{0x6D, 0x00}
	}
}

// EmulateType4NDEF puts PN532 into PICC ISO14443-4 target emulation mode (TgInitAsTarget 0x8C)
// and serves ndefMsg to a tapping smartphone until finished or canceled.
func (r *Reader) EmulateType4NDEF(ndefMsg []byte, duration time.Duration, logFn func(msg string)) error {
	emu, err := NewType4Emulator(ndefMsg)
	if err != nil {
		return err
	}
	if duration <= 0 {
		duration = 25 * time.Second
	}
	// 37-byte TgInitAsTarget payload: Passive + PICC only (0x05), ATQA=0004, UID=08 12 34 56, SAK=20
	params := make([]byte, 37)
	params[0] = 0x05
	copy(params[1:7], []byte{0x04, 0x00, 0x12, 0x34, 0x56, 0x20})

	if logFn != nil {
		logFn("已进入 Type 4 NDEF 模拟卡模式，请将手机 NFC 感应区贴近读卡器…")
	}
	initResp, err := r.Command(cmdTgInitAsTarget, params, duration)
	if err != nil {
		return err
	}
	if len(initResp) == 0 {
		return errors.New("未收到手机激活信号")
	}
	if logFn != nil {
		logFn("检测到手机 NFC 读取请求，正在交换 NDEF APDU…")
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if err := r.CheckCancel(); err != nil {
			return err
		}
		rx, err := r.Command(cmdTgGetData, nil, 2500*time.Millisecond)
		if err != nil || len(rx) == 0 || rx[0] != 0x00 {
			// Phone moved away after completing NDEF read!
			return nil
		}
		apdu := rx[1:]
		if len(apdu) > 0 && len(initResp) > 1 && bytes.Equal(apdu, initResp[1:]) {
			// Normal first APDU
		}
		reply := emu.Respond(apdu)
		txStatus, err := r.Command(cmdTgSetData, reply, 2000*time.Millisecond)
		if err != nil || len(txStatus) == 0 || txStatus[0] != 0x00 {
			return nil
		}
	}
	return nil
}

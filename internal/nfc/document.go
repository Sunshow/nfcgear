package nfc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NumSectors returns the sector count for a supported MIFARE Classic block capacity (20, 64, 128, 256).
func NumSectors(totalBlocks int) (int, error) {
	switch totalBlocks {
	case 20:
		return 5, nil
	case 64:
		return 16, nil
	case 128:
		return 32, nil
	case 256:
		return 40, nil // 32 * 4 + 8 * 16
	default:
		return 0, fmt.Errorf("不支持的 MIFARE Classic 块容量: %d (支持 20/64/128/256)", totalBlocks)
	}
}

// SectorBlockRange returns the starting block index and block count (4 or 16) for sector.
func SectorBlockRange(sector int) (start int, count int, err error) {
	switch {
	case sector >= 0 && sector < 32:
		return sector * 4, 4, nil
	case sector >= 32 && sector < 40:
		return 128 + (sector-32)*16, 16, nil
	default:
		return 0, 0, fmt.Errorf("扇区号越界: %d", sector)
	}
}

// SectorOfBlock maps a block index (0..255) to its owning sector (0..39).
func SectorOfBlock(block int) (int, error) {
	switch {
	case block >= 0 && block < 128:
		return block / 4, nil
	case block >= 128 && block < 256:
		return 32 + (block-128)/16, nil
	default:
		return 0, fmt.Errorf("块号越界: %d", block)
	}
}

// IsTrailerBlock reports whether block is the sector trailer of its sector.
func IsTrailerBlock(block int) bool {
	if block < 0 || block >= 256 {
		return false
	}
	if block < 128 {
		return block%4 == 3
	}
	return (block-128)%16 == 15
}

// BlockRoleLabel describes the role of block within its MIFARE Classic layout.
func BlockRoleLabel(block int) string {
	if block == 0 {
		return "厂商 / UID (块 0)"
	}
	if IsTrailerBlock(block) {
		return "扇区尾块 (密钥/控制位)"
	}
	return "数据块"
}

// SectorKeys holds verified Key A and Key B (12-char uppercase hex, or "" if unknown).
type SectorKeys struct {
	KeyA string `json:"A,omitempty"`
	KeyB string `json:"B,omitempty"`
}

func (k SectorKeys) StatusLabel() string {
	switch {
	case k.KeyA != "" && k.KeyB != "":
		return "Key A+B"
	case k.KeyA != "":
		return "仅 Key A"
	case k.KeyB != "":
		return "仅 Key B"
	default:
		return "密钥未知"
	}
}

// CardDocument represents an in-memory MIFARE Classic card dump (complete or partial).
type CardDocument struct {
	Format    string                `json:"format"`
	UpdatedAt string                `json:"updatedAt"`
	Card      CardInfo              `json:"card"`
	Blocks    []string              `json:"blocks"` // "" means unread/unknown; otherwise 32-char uppercase hex
	Keys      map[string]SectorKeys `json:"keys"`   // sector index as decimal string -> SectorKeys
	Notes     map[string]string     `json:"notes,omitempty"`
}

// NewEmptyDocument creates an unread CardDocument of totalBlocks capacity.
func NewEmptyDocument(totalBlocks int) (*CardDocument, error) {
	if _, err := NumSectors(totalBlocks); err != nil {
		return nil, err
	}
	return &CardDocument{
		Format:    "nfcgear-document-v1",
		UpdatedAt: time.Now().Format(time.RFC3339),
		Blocks:    make([]string, totalBlocks),
		Keys:      make(map[string]SectorKeys),
		Notes:     make(map[string]string),
	}, nil
}

// NewBlankFactoryDocument creates a complete factory-default Classic dump with a valid Block 0.
func NewBlankFactoryDocument(totalBlocks int, uid4Hex string) (*CardDocument, error) {
	doc, err := NewEmptyDocument(totalBlocks)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(uid4Hex) == "" {
		uid4Hex = "12345678"
	}
	sak := byte(0x08)
	atqa := "0400"
	if totalBlocks == 256 {
		sak = 0x18
		atqa = "0200"
	} else if totalBlocks == 20 {
		sak = 0x09
	}
	b0, err := BuildBlock0(uid4Hex, sak, atqa, "")
	if err != nil {
		return nil, err
	}
	doc.Blocks[0] = FormatHexUpper(b0)
	zeroHex := strings.Repeat("0", 32)
	trailerHex := "FFFFFFFFFFFFFF078069FFFFFFFFFFFF"

	sectors, _ := NumSectors(totalBlocks)
	for b := 1; b < totalBlocks; b++ {
		if IsTrailerBlock(b) {
			doc.Blocks[b] = trailerHex
		} else {
			doc.Blocks[b] = zeroHex
		}
	}
	for s := range sectors {
		doc.SetSectorKeys(s, SectorKeys{KeyA: "FFFFFFFFFFFF", KeyB: "FFFFFFFFFFFF"})
	}
	uidBytes, _ := ParseHexBytes(uid4Hex, 4)
	atqaBytes, _ := ParseHexBytes(atqa, 2)
	doc.BindCard(ClassifyCard(uidBytes, atqaBytes, sak))
	doc.Notes["source"] = "template"
	return doc, nil
}

// Clone returns a deep copy of doc.
func (d *CardDocument) Clone() *CardDocument {
	if d == nil {
		return nil
	}
	cp := &CardDocument{
		Format:    d.Format,
		UpdatedAt: d.UpdatedAt,
		Card:      d.Card,
		Blocks:    append([]string(nil), d.Blocks...),
		Keys:      make(map[string]SectorKeys, len(d.Keys)),
		Notes:     make(map[string]string, len(d.Notes)),
	}
	for k, v := range d.Keys {
		cp.Keys[k] = v
	}
	for k, v := range d.Notes {
		cp.Notes[k] = v
	}
	return cp
}

// BindCard records card identification metadata on the document.
func (d *CardDocument) BindCard(c CardInfo) {
	d.Card = c
	d.UpdatedAt = time.Now().Format(time.RFC3339)
}

func (d *CardDocument) SetSectorKeys(sector int, k SectorKeys) {
	if d.Keys == nil {
		d.Keys = make(map[string]SectorKeys)
	}
	if k.KeyA != "" {
		k.KeyA = CleanHex(k.KeyA)
	}
	if k.KeyB != "" {
		k.KeyB = CleanHex(k.KeyB)
	}
	d.Keys[strconv.Itoa(sector)] = k
}

func (d *CardDocument) GetSectorKeys(sector int) SectorKeys {
	if d == nil || d.Keys == nil {
		return SectorKeys{}
	}
	return d.Keys[strconv.Itoa(sector)]
}

func (d *CardDocument) TrailerKeysKnown(sector int) bool {
	sk := d.GetSectorKeys(sector)
	return len(sk.KeyA) == 12 && len(sk.KeyB) == 12
}

func (d *CardDocument) KnownBlockCount() int {
	if d == nil {
		return 0
	}
	n := 0
	for _, b := range d.Blocks {
		if len(b) == 32 {
			n++
		}
	}
	return n
}

func (d *CardDocument) VerifiedKeyCount() (known int, total int) {
	if d == nil {
		return 0, 0
	}
	secs, err := NumSectors(len(d.Blocks))
	if err != nil {
		return 0, 0
	}
	total = secs * 2
	for s := range secs {
		sk := d.GetSectorKeys(s)
		if len(sk.KeyA) == 12 {
			known++
		}
		if len(sk.KeyB) == 12 {
			known++
		}
	}
	return known, total
}

func (d *CardDocument) AllKnownKeys() []string {
	if d == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(k string) {
		k = CleanHex(k)
		if len(k) == 12 && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, sk := range d.Keys {
		add(sk.KeyA)
		add(sk.KeyB)
	}
	for i, blk := range d.Blocks {
		if IsTrailerBlock(i) && len(blk) == 32 {
			sec, _ := SectorOfBlock(i)
			if d.Notes["source"] != "live" || d.GetSectorKeys(sec).KeyA != "" {
				add(blk[0:12])
			}
			if d.Notes["source"] != "live" || d.GetSectorKeys(sec).KeyB != "" {
				add(blk[20:32])
			}
		}
	}
	return out
}

// Validate checks block capacity and ensures every non-empty block is 16 valid bytes (32 hex chars).
func (d *CardDocument) Validate() error {
	if d == nil {
		return errors.New("文档为空")
	}
	if _, err := NumSectors(len(d.Blocks)); err != nil {
		return err
	}
	for i, b := range d.Blocks {
		if b == "" {
			continue
		}
		if _, err := ParseHexBytes(b, 16); err != nil {
			return fmt.Errorf("块 %d 格式非法: %w", i, err)
		}
	}
	return nil
}

// AccessCondition represents the decoded 3-bit access conditions C1C2C3 for groups 0,1,2 and trailer 3.
type AccessCondition struct {
	Conditions      [4]byte   `json:"conditions"` // each 0..7: (C1<<2)|(C2<<1)|C3
	GPB             byte      `json:"gpb"`
	Descriptions    [4]string `json:"descriptions"`
	DataWritable    [3]bool   `json:"dataWritable"`
	TrailerWritable bool      `json:"trailerWritable"`
	IsFactory       bool      `json:"isFactory"`
}

var dataAccessDescriptions = [8]string{
	"000 · 读:A|B · 写:A|B · 增:A|B · 减:A|B (出厂传输态)",
	"001 · 读:A|B · 写:禁止 · 增:禁止 · 减:A|B (只读/扣款值块)",
	"010 · 读:A|B · 写:禁止 · 增:禁止 · 减:禁止 (只读数据块)",
	"011 · 读:B · 写:B · 增:禁止 · 减:禁止 (仅 Key B 读写)",
	"100 · 读:A|B · 写:B · 增:禁止 · 减:禁止 (A/B读，仅 B 写)",
	"101 · 读:B · 写:禁止 · 增:禁止 · 减:禁止 (仅 Key B 只读)",
	"110 · 读:A|B · 写:B · 增:B · 减:A|B (标准电子钱包值块)",
	"111 · 读:禁止 · 写:禁止 · 增:禁止 · 减:禁止 (完全锁死)",
}

var trailerAccessDescriptions = [8]string{
	"000 · KeyA写:A · 控制位读:A/写:禁 · KeyB读/写:A",
	"001 · KeyA写:A · 控制位读/写:A · KeyB读/写:A (出厂默认)",
	"010 · KeyA写:禁 · 控制位读:A/写:禁 · KeyB读:A/写:禁 (尾块只读锁定)",
	"011 · KeyA写:B · 控制位读:A|B/写:B · KeyB写:B (推荐生产安全态)",
	"100 · KeyA写:B · 控制位读:A|B/写:禁 · KeyB写:B (控制位固化，KeyB可改密)",
	"101 · KeyA写:禁 · 控制位读:A|B/写:B · KeyB写:禁",
	"110 · KeyA写:禁 · 控制位读:A|B/写:禁 · KeyB写:禁 (尾块永久冻结)",
	"111 · KeyA写:禁 · 控制位读:A|B/写:禁 · KeyB写:禁 (尾块永久冻结)",
}

// DecodeAccessBits validates the inverted nibble redundancy of bytes 6..8 in a 16-byte trailer
// (or 4-byte ACL slice) and returns decoded permissions.
func DecodeAccessBits(trailerOrACL []byte) (AccessCondition, error) {
	var acl []byte
	switch len(trailerOrACL) {
	case 16:
		acl = trailerOrACL[6:10]
	case 4:
		acl = trailerOrACL
	default:
		return AccessCondition{}, fmt.Errorf("访问位解析需要 16 字节尾块或 4 字节控制字，实际 %d 字节", len(trailerOrACL))
	}
	c1 := (acl[1] >> 4) & 0x0F
	c2 := acl[2] & 0x0F
	c3 := (acl[2] >> 4) & 0x0F

	invC1 := acl[0] & 0x0F
	invC2 := (acl[0] >> 4) & 0x0F
	invC3 := acl[1] & 0x0F

	if invC1 != (c1^0x0F) || invC2 != (c2^0x0F) || invC3 != (c3^0x0F) {
		return AccessCondition{}, fmt.Errorf(
			"访问控制位取反冗余校验不合法 (%s)，写入此尾块将永久锁死该扇区",
			FormatHexSpaced(acl[:3]),
		)
	}

	var out AccessCondition
	out.GPB = acl[3]
	for i := range 4 {
		cond := (((c1 >> i) & 1) << 2) | (((c2 >> i) & 1) << 1) | ((c3 >> i) & 1)
		out.Conditions[i] = cond
		if i < 3 {
			out.Descriptions[i] = dataAccessDescriptions[cond]
			out.DataWritable[i] = cond == 0 || cond == 3 || cond == 4 || cond == 6
		} else {
			out.Descriptions[3] = trailerAccessDescriptions[cond]
			out.TrailerWritable = cond == 1 || cond == 3 || cond == 5
		}
	}
	out.IsFactory = acl[0] == 0xFF && acl[1] == 0x07 && acl[2] == 0x80
	return out, nil
}

// EncodeAccessBits encodes four 3-bit access conditions (0..7) + GPB into 4 valid trailer bytes [6..9].
func EncodeAccessBits(conditions [4]byte, gpb byte) ([4]byte, error) {
	var c1, c2, c3 byte
	for i := range 4 {
		if conditions[i] > 7 {
			return [4]byte{}, fmt.Errorf("访问条件组 %d 超出范围 (0..7): %d", i, conditions[i])
		}
		c1 |= ((conditions[i] >> 2) & 1) << i
		c2 |= ((conditions[i] >> 1) & 1) << i
		c3 |= (conditions[i] & 1) << i
	}
	invC1 := (^c1) & 0x0F
	invC2 := (^c2) & 0x0F
	invC3 := (^c3) & 0x0F
	return [4]byte{
		(invC2 << 4) | invC1,
		(c1 << 4) | invC3,
		(c3 << 4) | c2,
		gpb,
	}, nil
}

// EncodeValueBlock encodes a 32-bit signed integer and backup block address into a 16-byte MIFARE Value Block.
func EncodeValueBlock(val int32, addr byte) []byte {
	out := make([]byte, 16)
	u := uint32(val)
	inv := ^u
	binary.LittleEndian.PutUint32(out[0:4], u)
	binary.LittleEndian.PutUint32(out[4:8], inv)
	binary.LittleEndian.PutUint32(out[8:12], u)
	out[12] = addr
	out[13] = ^addr
	out[14] = addr
	out[15] = ^addr
	return out
}

// DecodeValueBlock checks whether block16 obeys MIFARE Value Block redundancy and returns (value, addr, true).
func DecodeValueBlock(block16 []byte) (int32, byte, bool) {
	if len(block16) != 16 {
		return 0, 0, false
	}
	v1 := binary.LittleEndian.Uint32(block16[0:4])
	vInv := binary.LittleEndian.Uint32(block16[4:8])
	v2 := binary.LittleEndian.Uint32(block16[8:12])
	if v1 != v2 || v1 != ^vInv {
		return 0, 0, false
	}
	a := block16[12]
	if block16[13] != ^a || block16[14] != a || block16[15] != ^a {
		return 0, 0, false
	}
	return int32(v1), a, true
}

// LoadDocumentFile loads a card dump from .json, .mfd, .bin, .dump, .mct, .txt, or .eml.
func LoadDocumentFile(path string) (*CardDocument, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取转储文件失败: %w", err)
	}
	return ParseDocumentBytes(filepath.Base(path), raw)
}

// ParseDocumentBytes auto-detects and parses JSON (NFCGear & PCR532 Studio), binary MFD/BIN/DUMP, MCT, or EML.
func ParseDocumentBytes(filename string, raw []byte) (*CardDocument, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	trimmed := bytes.TrimSpace(raw)

	if ext == ".json" || (len(trimmed) > 0 && trimmed[0] == '{') {
		return parseJSONDocument(trimmed)
	}
	if ext == ".mfd" || ext == ".bin" || ext == ".dump" {
		return parseBinaryDocument(raw)
	}
	if len(raw) == 320 || len(raw) == 1024 || len(raw) == 2048 || len(raw) == 4096 {
		// Check if it's binary (contains non-text bytes)
		for _, b := range raw {
			if b == 0 || (b < 0x09) {
				return parseBinaryDocument(raw)
			}
		}
	}
	return parseTextHexDocument(string(raw))
}

func parseJSONDocument(raw []byte) (*CardDocument, error) {
	// Support both NFCGear's []string and PCR532 Studio's []*string ("blocks": ["...", null])
	var wire struct {
		Format    string                       `json:"format"`
		UpdatedAt string                       `json:"updatedAt"`
		Card      *CardInfo                    `json:"card"`
		Blocks    []*string                    `json:"blocks"`
		Keys      map[string]map[string]string `json:"keys"`
		Notes     map[string]string            `json:"notes"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("解析 JSON 转储失败: %w", err)
	}
	doc, err := NewEmptyDocument(len(wire.Blocks))
	if err != nil {
		return nil, err
	}
	if wire.UpdatedAt != "" {
		doc.UpdatedAt = wire.UpdatedAt
	}
	if wire.Card != nil {
		card := *wire.Card
		if card.Family == "" && card.UID != "" && card.ATQA != "" && card.SAK != "" {
			u, _ := ParseHexBytes(card.UID, 0)
			a, _ := ParseHexBytes(card.ATQA, 0)
			s, _ := ParseHexBytes(card.SAK, 1)
			if len(s) == 1 {
				card = ClassifyCard(u, a, s[0])
			}
		}
		doc.Card = card
	}
	for i, p := range wire.Blocks {
		if p == nil || strings.TrimSpace(*p) == "" || strings.Contains(*p, "-") || strings.Contains(*p, "?") {
			doc.Blocks[i] = ""
			continue
		}
		cleaned := CleanHex(*p)
		if _, err := ParseHexBytes(cleaned, 16); err != nil {
			return nil, fmt.Errorf("JSON 块 %d 格式错误: %w", i, err)
		}
		doc.Blocks[i] = cleaned
	}
	for sec, kv := range wire.Keys {
		doc.Keys[sec] = SectorKeys{
			KeyA: CleanHex(kv["A"]),
			KeyB: CleanHex(kv["B"]),
		}
	}
	for k, v := range wire.Notes {
		doc.Notes[k] = v
	}
	populateMetadataFromBlock0(doc)
	return doc, nil
}

func parseBinaryDocument(raw []byte) (*CardDocument, error) {
	if len(raw)%16 != 0 {
		return nil, fmt.Errorf("二进制转储长度 (%d 字节) 不是 16 的整数倍", len(raw))
	}
	totalBlocks := len(raw) / 16
	doc, err := NewEmptyDocument(totalBlocks)
	if err != nil {
		return nil, err
	}
	for i := range totalBlocks {
		chunk := raw[i*16 : (i+1)*16]
		doc.Blocks[i] = FormatHexUpper(chunk)
		if IsTrailerBlock(i) {
			sec, _ := SectorOfBlock(i)
			doc.SetSectorKeys(sec, SectorKeys{
				KeyA: FormatHexUpper(chunk[0:6]),
				KeyB: FormatHexUpper(chunk[10:16]),
			})
		}
	}
	doc.Notes["source"] = "binary"
	populateMetadataFromBlock0(doc)
	return doc, nil
}

func parseTextHexDocument(text string) (*CardDocument, error) {
	lines := strings.Split(text, "\n")
	isMCT := false
	for _, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "+Sector:") {
			isMCT = true
			break
		}
	}

	if isMCT {
		secMap := make(map[int][]string)
		curSec := -1
		maxSec := -1
		for _, ln := range lines {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			if after, ok := strings.CutPrefix(ln, "+Sector:"); ok {
				n, err := strconv.Atoi(strings.TrimSpace(after))
				if err != nil || n < 0 || n >= 40 {
					return nil, fmt.Errorf("MCT 扇区标题无效: %s", ln)
				}
				curSec = n
				if n > maxSec {
					maxSec = n
				}
				continue
			}
			if curSec < 0 {
				continue
			}
			secMap[curSec] = append(secMap[curSec], ln)
		}
		totalBlocks := 64
		switch {
		case maxSec < 5 && len(secMap) <= 5 && maxSec >= 0 && len(secMap) == 5:
			totalBlocks = 20
		case maxSec < 16:
			totalBlocks = 64
		case maxSec < 32:
			totalBlocks = 128
		default:
			totalBlocks = 256
		}
		doc, err := NewEmptyDocument(totalBlocks)
		if err != nil {
			return nil, err
		}
		numSec, _ := NumSectors(totalBlocks)
		for s := range numSec {
			first, count, _ := SectorBlockRange(s)
			rows := secMap[s]
			for idx := 0; idx < count && idx < len(rows); idx++ {
				row := strings.TrimSpace(rows[idx])
				if strings.Contains(row, "-") || strings.Contains(row, "?") {
					continue
				}
				cleaned := CleanHex(row)
				if _, err := ParseHexBytes(cleaned, 16); err != nil {
					return nil, fmt.Errorf("MCT 扇区 %d 块 %d 格式非法: %w", s, idx, err)
				}
				doc.Blocks[first+idx] = cleaned
				if idx == count-1 {
					doc.SetSectorKeys(s, SectorKeys{
						KeyA: cleaned[0:12],
						KeyB: cleaned[20:32],
					})
				}
			}
		}
		doc.Notes["source"] = "mct"
		populateMetadataFromBlock0(doc)
		return doc, nil
	}

	// EML / plain hex lines format
	var hexBlocks []string
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.Contains(ln, "-") || strings.Contains(ln, "?") {
			hexBlocks = append(hexBlocks, "")
			continue
		}
		cleaned := CleanHex(ln)
		if _, err := ParseHexBytes(cleaned, 16); err != nil {
			return nil, fmt.Errorf("EML 第 %d 块格式错误: %w", len(hexBlocks), err)
		}
		hexBlocks = append(hexBlocks, cleaned)
	}
	doc, err := NewEmptyDocument(len(hexBlocks))
	if err != nil {
		return nil, err
	}
	copy(doc.Blocks, hexBlocks)
	for i, blk := range doc.Blocks {
		if IsTrailerBlock(i) && blk != "" {
			sec, _ := SectorOfBlock(i)
			doc.SetSectorKeys(sec, SectorKeys{
				KeyA: blk[0:12],
				KeyB: blk[20:32],
			})
		}
	}
	doc.Notes["source"] = "eml"
	populateMetadataFromBlock0(doc)
	return doc, nil
}

func populateMetadataFromBlock0(doc *CardDocument) {
	if doc == nil || len(doc.Blocks) == 0 || doc.Blocks[0] == "" || doc.Card.UID != "" {
		return
	}
	raw0, err := ParseHexBytes(doc.Blocks[0], 16)
	if err != nil {
		return
	}
	doc.Card = ClassifyCard(raw0[0:4], raw0[6:8], raw0[5])
}

// ExportBytes serializes the document to ".json", ".mfd" / ".bin" / ".dump", ".mct", or ".eml".
func (d *CardDocument) ExportBytes(ext string) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	ext = strings.ToLower(strings.TrimSpace(ext))
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	switch ext {
	case ".json":
		// Write null for unknown blocks so PCR532 Studio & NFCGear round-trip cleanly.
		blocksWire := make([]*string, len(d.Blocks))
		for i, b := range d.Blocks {
			if b != "" {
				v := b
				blocksWire[i] = &v
			}
		}
		payload := struct {
			Format    string                `json:"format"`
			UpdatedAt string                `json:"updatedAt"`
			Card      CardInfo              `json:"card"`
			Blocks    []*string             `json:"blocks"`
			Keys      map[string]SectorKeys `json:"keys"`
			Notes     map[string]string     `json:"notes,omitempty"`
		}{
			Format:    "nfcgear-document-v1",
			UpdatedAt: time.Now().Format(time.RFC3339),
			Card:      d.Card,
			Blocks:    blocksWire,
			Keys:      d.Keys,
			Notes:     d.Notes,
		}
		return json.MarshalIndent(payload, "", "  ")

	case ".mfd", ".bin", ".dump":
		if d.KnownBlockCount() < len(d.Blocks) {
			return nil, fmt.Errorf("存在 %d 个未读取块，请导出为 .json 或 .mct 以保留未知块状态（完整数据才可导出二进制 .mfd/.bin）", len(d.Blocks)-d.KnownBlockCount())
		}
		secs, _ := NumSectors(len(d.Blocks))
		if d.Notes["source"] == "live" {
			for s := range secs {
				if !d.TrailerKeysKnown(s) {
					return nil, fmt.Errorf("扇区 %d 尚有未恢复的隐藏密钥，导出二进制将写入全 0 伪密钥；请先恢复密钥或保存为 .json", s)
				}
			}
		}
		out := make([]byte, 0, len(d.Blocks)*16)
		for _, b := range d.Blocks {
			raw, _ := ParseHexBytes(b, 16)
			out = append(out, raw...)
		}
		return out, nil

	case ".mct", ".txt":
		var sb strings.Builder
		secs, _ := NumSectors(len(d.Blocks))
		unknownLine := strings.Repeat("-", 32)
		for s := range secs {
			fmt.Fprintf(&sb, "+Sector: %d\n", s)
			first, count, _ := SectorBlockRange(s)
			for b := first; b < first+count; b++ {
				if d.Blocks[b] == "" {
					sb.WriteString(unknownLine + "\n")
				} else {
					sb.WriteString(d.Blocks[b] + "\n")
				}
			}
		}
		return []byte(sb.String()), nil

	case ".eml":
		var sb strings.Builder
		unknownLine := strings.Repeat("-", 32)
		for _, b := range d.Blocks {
			if b == "" {
				sb.WriteString(unknownLine + "\n")
			} else {
				sb.WriteString(b + "\n")
			}
		}
		return []byte(sb.String()), nil

	default:
		return nil, fmt.Errorf("不支持的导出格式: %s", ext)
	}
}

// SaveAtomic writes data atomically via a temporary file in the target directory.
func SaveAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".nfcgear-%d.tmp", time.Now().UnixNano()))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ToPrettyHexText renders a human-readable sector/block dump suitable for diffing in editor.DiffView.
func (d *CardDocument) ToPrettyHexText() string {
	if d == nil {
		return ""
	}
	var sb strings.Builder
	secs, err := NumSectors(len(d.Blocks))
	if err != nil {
		return ""
	}
	for s := range secs {
		first, count, _ := SectorBlockRange(s)
		sk := d.GetSectorKeys(s)
		fmt.Fprintf(&sb, "# 扇区 %02d (%s)\n", s, sk.StatusLabel())
		for b := first; b < first+count; b++ {
			role := "DATA"
			if b == 0 {
				role = "UID0"
			} else if IsTrailerBlock(b) {
				role = "TRLR"
			}
			val := d.Blocks[b]
			if val == "" {
				val = "?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??"
			} else {
				raw, _ := ParseHexBytes(val, 16)
				val = FormatHexSpaced(raw)
			}
			fmt.Fprintf(&sb, "%03d %s %s\n", b, role, val)
		}
	}
	return sb.String()
}

// BlockDiff describes a difference between two dumps at a given block.
type BlockDiff struct {
	Block        int    `json:"block"`
	Sector       int    `json:"sector"`
	Role         string `json:"role"`
	HexA         string `json:"hexA"`
	HexB         string `json:"hexB"`
	ChangedBytes int    `json:"changedBytes"`
}

// CompareDocuments compares two card dumps block-by-block.
func CompareDocuments(a, b *CardDocument) ([]BlockDiff, string) {
	if a == nil || b == nil {
		return nil, "请先加载两个待比较的转储文件"
	}
	maxLen := max(len(a.Blocks), len(b.Blocks))
	var diffs []BlockDiff
	totalChangedBytes := 0
	for idx := range maxLen {
		var ha, hb string
		if idx < len(a.Blocks) {
			ha = a.Blocks[idx]
		}
		if idx < len(b.Blocks) {
			hb = b.Blocks[idx]
		}
		if ha == hb {
			continue
		}
		changed := 16
		ra, errA := ParseHexBytes(ha, 16)
		rb, errB := ParseHexBytes(hb, 16)
		if errA == nil && errB == nil {
			changed = 0
			for i := range 16 {
				if ra[i] != rb[i] {
					changed++
				}
			}
		}
		sec, _ := SectorOfBlock(idx)
		diffs = append(diffs, BlockDiff{
			Block:        idx,
			Sector:       sec,
			Role:         BlockRoleLabel(idx),
			HexA:         ha,
			HexB:         hb,
			ChangedBytes: changed,
		})
		totalChangedBytes += changed
	}
	if len(diffs) == 0 {
		return nil, fmt.Sprintf("两份转储完全一致（共 %d 块）", maxLen)
	}
	summary := fmt.Sprintf("共发现 %d 个差异块（累计 %d 字节不同）", len(diffs), totalChangedBytes)
	return diffs, summary
}

// MergeDocuments merges two partial dumps of the same card, returning an error on any conflicting block or key.
func MergeDocuments(a, b *CardDocument) (*CardDocument, error) {
	if a == nil || b == nil {
		return nil, errors.New("合并需要两份有效的卡片转储")
	}
	if len(a.Blocks) != len(b.Blocks) {
		return nil, fmt.Errorf("两份转储容量不一致 (%d 块 vs %d 块)", len(a.Blocks), len(b.Blocks))
	}
	if a.Card.UID != "" && b.Card.UID != "" && !strings.EqualFold(a.Card.UID, b.Card.UID) {
		return nil, fmt.Errorf("两份转储属于不同 UID 的卡片 (%s vs %s)", a.Card.UID, b.Card.UID)
	}
	out := a.Clone()
	if out.Card.UID == "" {
		out.Card = b.Card
	}
	for i := range out.Blocks {
		if out.Blocks[i] == "" {
			out.Blocks[i] = b.Blocks[i]
		} else if b.Blocks[i] != "" && !strings.EqualFold(out.Blocks[i], b.Blocks[i]) {
			if !IsTrailerBlock(i) {
				return nil, fmt.Errorf("块 %d 数据冲突: %s vs %s", i, out.Blocks[i], b.Blocks[i])
			}
			// For trailer blocks, check access bits [12..20] equality and combine non-zero keys
			if !strings.EqualFold(out.Blocks[i][12:20], b.Blocks[i][12:20]) {
				return nil, fmt.Errorf("尾块 %d 访问控制位冲突: %s vs %s", i, out.Blocks[i][12:20], b.Blocks[i][12:20])
			}
		}
	}
	secs, _ := NumSectors(len(out.Blocks))
	for s := range secs {
		ka := a.GetSectorKeys(s)
		kb := b.GetSectorKeys(s)
		merged := ka
		if merged.KeyA == "" {
			merged.KeyA = kb.KeyA
		} else if kb.KeyA != "" && !strings.EqualFold(merged.KeyA, kb.KeyA) {
			return nil, fmt.Errorf("扇区 %d Key A 冲突: %s vs %s", s, merged.KeyA, kb.KeyA)
		}
		if merged.KeyB == "" {
			merged.KeyB = kb.KeyB
		} else if kb.KeyB != "" && !strings.EqualFold(merged.KeyB, kb.KeyB) {
			return nil, fmt.Errorf("扇区 %d Key B 冲突: %s vs %s", s, merged.KeyB, kb.KeyB)
		}
		out.SetSectorKeys(s, merged)

		first, count, _ := SectorBlockRange(s)
		tr := first + count - 1
		if out.Blocks[tr] != "" {
			raw, _ := ParseHexBytes(out.Blocks[tr], 16)
			if len(merged.KeyA) == 12 {
				kbytes, _ := ParseHexBytes(merged.KeyA, 6)
				copy(raw[0:6], kbytes)
			}
			if len(merged.KeyB) == 12 {
				kbytes, _ := ParseHexBytes(merged.KeyB, 6)
				copy(raw[10:16], kbytes)
			}
			out.Blocks[tr] = FormatHexUpper(raw)
		}
	}
	slices.Sort(out.AllKnownKeys())
	out.UpdatedAt = time.Now().Format(time.RFC3339)
	return out, nil
}

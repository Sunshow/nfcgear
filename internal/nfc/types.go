package nfc

import "fmt"

// CardFamily classifies an ISO14443A card family.
type CardFamily string

const (
	FamilyClassicMini CardFamily = "MIFARE Classic Mini (S20)"
	FamilyClassic1K   CardFamily = "MIFARE Classic 1K (S50)"
	FamilyClassic2K   CardFamily = "MIFARE Classic 2K / Plus 2K"
	FamilyClassic4K   CardFamily = "MIFARE Classic 4K (S70)"
	FamilyUltralight  CardFamily = "NTAG / MIFARE Ultralight"
	FamilyISO14443_4  CardFamily = "ISO14443-4 CPU / DESFire"
	FamilyUnknown     CardFamily = "未知 ISO14443A 卡片"
)

// CardInfo holds ISO14443A anti-collision and capability detection details.
type CardInfo struct {
	UID            string            `json:"uid"`
	ATQA           string            `json:"atqa"`
	SAK            string            `json:"sak"`
	Family         CardFamily        `json:"family"`
	ClassicBlocks  int               `json:"classicBlocks"` // 0 if not Classic-compatible
	Description    string            `json:"description"`
	Magic          MagicCapabilities `json:"magic"`
	MagicProbed    bool              `json:"magicProbed"`
	NTAGType       string            `json:"ntagType,omitempty"`
	NTAGUserPages  int               `json:"ntagUserPages,omitempty"`
	NTAGTotalPages int               `json:"ntagTotalPages,omitempty"`
}

// UIDBytes returns the decoded UID bytes.
func (c CardInfo) UIDBytes() ([]byte, error) {
	return ParseHexBytes(c.UID, 0)
}

// AuthUID returns the last 4 bytes of UID used for MIFARE Classic authentication.
func (c CardInfo) AuthUID() ([4]byte, error) {
	var out [4]byte
	raw, err := c.UIDBytes()
	if err != nil {
		return out, err
	}
	if len(raw) < 4 {
		return out, fmt.Errorf("UID 长度不足 4 字节: %s", c.UID)
	}
	copy(out[:], raw[len(raw)-4:])
	return out, nil
}

// IsClassic reports whether the card uses MIFARE Classic sector/block layout.
func (c CardInfo) IsClassic() bool {
	return c.ClassicBlocks > 0
}

// IsNTAG reports whether the card is an NTAG / Ultralight Type 2 family tag.
func (c CardInfo) IsNTAG() bool {
	return c.SAK == "00"
}

// MagicCapabilities summarizes non-destructive development card capability probe results.
type MagicCapabilities struct {
	Gen1aDirect     bool   `json:"gen1aDirect"`     // Responds to 0x40(7) + 0x43(8+P) direct command
	NTAGDirect20    bool   `json:"ntagDirect20"`    // Responds to 0x20(7) + 0x23(8+P) direct command
	RecommendedMode string `json:"recommendedMode"` // Recommended Sector 0 write mode
	Summary         string `json:"summary"`
}

// FirmwareInfo describes the connected PN532 / PCR532 controller.
type FirmwareInfo struct {
	IC       byte   `json:"ic"`
	Ver      byte   `json:"ver"`
	Rev      byte   `json:"rev"`
	Support  byte   `json:"support"`
	PortPath string `json:"portPath"`
	BaudRate int    `json:"baudRate"`
}

func (f FirmwareInfo) String() string {
	return fmt.Sprintf("PN5%02X v%d.%d (Support 0x%02X)", f.IC, f.Ver, f.Rev, f.Support)
}

// ClassifyCard maps ATQA, SAK, and UID bytes to a CardInfo summary.
func ClassifyCard(uid, atqa []byte, sak byte) CardInfo {
	uidHex := FormatHexUpper(uid)
	atqaHex := FormatHexUpper(atqa)
	sakHex := fmt.Sprintf("%02X", sak)

	info := CardInfo{
		UID:  uidHex,
		ATQA: atqaHex,
		SAK:  sakHex,
	}

	switch sak {
	case 0x00:
		info.Family = FamilyUltralight
		info.ClassicBlocks = 0
	case 0x09:
		info.Family = FamilyClassicMini
		info.ClassicBlocks = 20
	case 0x08, 0x88:
		info.Family = FamilyClassic1K
		info.ClassicBlocks = 64
	case 0x10, 0x11:
		info.Family = FamilyClassic2K
		info.ClassicBlocks = 128
	case 0x18, 0x98:
		info.Family = FamilyClassic4K
		info.ClassicBlocks = 256
	case 0x20, 0x28:
		if (atqaHex == "0004" || atqaHex == "0400") && sak == 0x28 {
			info.Family = FamilyClassic1K
			info.ClassicBlocks = 64
		} else {
			info.Family = FamilyISO14443_4
		}
	default:
		info.Family = FamilyUnknown
	}

	info.Description = fmt.Sprintf("%s · %d 字节 UID · ATQA %s / SAK %s", info.Family, len(uid), atqaHex, sakHex)
	return info
}

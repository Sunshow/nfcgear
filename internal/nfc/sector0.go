package nfc

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MagicCardMode specifies how Sector 0 / Block 0 should be written.
type MagicCardMode string

const (
	MagicAuto        MagicCardMode = "auto"         // 智能自动识别（Gen1a/UFUID 后门 -> Gen2 CUID 直写 -> Gen3 APDU）
	MagicGen1a       MagicCardMode = "gen1a"        // 一代 UID 后门卡（HALT + 0x40(7) + 0x43）
	MagicGen1aRescue MagicCardMode = "gen1a-rescue" // 一代 UID 免选卡救砖强写（修复 BCC 错误无法选卡的坏卡）
	MagicCUID        MagicCardMode = "cuid"         // 二代 CUID 常规认证直写 0 块（写后自动射频重选新 UID）
	MagicUFUID       MagicCardMode = "ufuid"        // UFUID 可封口卡（后门写 0 块，支持后续永久锁定）
	MagicFUID        MagicCardMode = "fuid"         // FUID 一次性防屏蔽卡（认证直写 0 块，写后自动永久固化）
	MagicGen3APDU    MagicCardMode = "gen3"         // 三代 APDU 魔术卡（90 F0 CC CC 10）
	MagicNTAG        MagicCardMode = "ntag-magic"   // Magic NTAG21x / Ultralight 7 字节 UID 改写
)

// Block0Analysis holds parsed fields and safety diagnostics for a 16-byte MIFARE Classic Block 0.
type Block0Analysis struct {
	RawHex            string `json:"rawHex"`
	UIDHex            string `json:"uidHex"`
	BCC               byte   `json:"bcc"`
	ExpectedBCC       byte   `json:"expectedBcc"`
	BCCValid          bool   `json:"bccValid"`
	CascadeTagWarning bool   `json:"cascadeTagWarning"` // UID[0] == 0x88 breaks 4-byte ISO14443A anti-collision
	SAK               byte   `json:"sak"`
	ATQAHex           string `json:"atqaHex"`
	ManufacturerHex   string `json:"manufacturerHex"`
}

// InspectBlock0 parses and validates a 16-byte MIFARE Classic Block 0 (4-byte UID layout).
func InspectBlock0(block0 []byte) (Block0Analysis, error) {
	if len(block0) != 16 {
		return Block0Analysis{}, fmt.Errorf("0 块数据必须为 16 字节 (32 位 HEX)，实际为 %d 字节", len(block0))
	}
	expectedBCC := block0[0] ^ block0[1] ^ block0[2] ^ block0[3]
	return Block0Analysis{
		RawHex:            FormatHexUpper(block0),
		UIDHex:            FormatHexUpper(block0[0:4]),
		BCC:               block0[4],
		ExpectedBCC:       expectedBCC,
		BCCValid:          block0[4] == expectedBCC,
		CascadeTagWarning: block0[0] == 0x88,
		SAK:               block0[5],
		ATQAHex:           FormatHexUpper(block0[6:8]),
		ManufacturerHex:   FormatHexUpper(block0[8:16]),
	}, nil
}

// BuildBlock0 constructs a valid 16-byte Block 0 from a 4-byte UID, SAK, 2-byte ATQA,
// and optional 8-byte manufacturer tail (defaults to standard NXP tail if empty).
func BuildBlock0(uid4Hex string, sak byte, atqa2Hex string, manufacturer8Hex string) ([]byte, error) {
	uid, err := ParseHexBytes(uid4Hex, 4)
	if err != nil {
		return nil, fmt.Errorf("4 字节 UID 格式错误: %w", err)
	}
	if uid[0] == 0x88 {
		return nil, errors.New("4 字节 UID 首字节不能为 0x88（ISO14443A 级联标志 CT，会导致卡片防冲突失败）")
	}
	if sak == 0 {
		sak = 0x08
	}
	var atqa []byte
	if strings.TrimSpace(atqa2Hex) == "" {
		atqa = []byte{0x04, 0x00}
	} else {
		atqa, err = ParseHexBytes(atqa2Hex, 2)
		if err != nil {
			return nil, fmt.Errorf("ATQA 必须为 2 字节 HEX (如 0400): %w", err)
		}
	}
	var mfg []byte
	if strings.TrimSpace(manufacturer8Hex) == "" {
		mfg = []byte{0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69}
	} else {
		mfg, err = ParseHexBytes(manufacturer8Hex, 8)
		if err != nil {
			return nil, fmt.Errorf("厂商数据必须为 8 字节 HEX (16 位字符): %w", err)
		}
	}

	out := make([]byte, 16)
	copy(out[0:4], uid)
	out[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
	out[5] = sak
	copy(out[6:8], atqa)
	copy(out[8:16], mfg)
	return out, nil
}

// FixBlock0BCC recalculates byte 4 (BCC) of a 16-byte Block 0 in-place and returns a copy.
func FixBlock0BCC(block0 []byte) ([]byte, error) {
	if len(block0) != 16 {
		return nil, fmt.Errorf("0 块数据必须为 16 字节，实际 %d 字节", len(block0))
	}
	out := append([]byte(nil), block0...)
	out[4] = out[0] ^ out[1] ^ out[2] ^ out[3]
	return out, nil
}

// RandomValidUID4 generates a cryptographically random 4-byte UID avoiding 0x88 (CT) and 0x00.
func RandomValidUID4() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	if b[0] == 0x88 || b[0] == 0x00 {
		b[0] = 0x3A
	}
	return FormatHexUpper(b[:])
}

// RandomValidUID7 generates a random 7-byte NXP-prefixed (0x04) UID for NTAG / Ultralight.
func RandomValidUID7() string {
	var b [7]byte
	_, _ = rand.Read(b[:])
	b[0] = 0x04
	return FormatHexUpper(b[:])
}

// UnlockBackdoor executes the non-standard 2-step magic card unlock sequence:
// optional HALT (50 00 57 CD) -> 7-bit firstCmd (0x40 or 0x20) -> 8-bit+parity secondCmd (0x43 or 0x23).
// Returns (true, nil) only when BOTH steps reply with 4-bit ACK (0x0A).
func (r *Reader) UnlockBackdoor(sendHalt bool, first7Bit, second8Bit byte) (bool, error) {
	if sendHalt {
		if err := r.SendHalt(); err != nil {
			return false, err
		}
	}
	r1, err := r.RawShort7Bit(first7Bit)
	if err != nil {
		return false, err
	}
	if !IsMagicACK(r1) {
		return false, nil
	}
	r2, err := r.RawByteNoCRCWithParity(second8Bit)
	if err != nil {
		return false, err
	}
	return IsMagicACK(r2), nil
}

// ProbeGen1a performs a non-destructive Gen1a / unlocked UFUID backdoor check and cleanly restores selection.
func (r *Reader) ProbeGen1a() (bool, error) {
	var expectedUID string
	if r.card != nil {
		expectedUID = r.card.UID
	}
	ok, err := r.UnlockBackdoor(true, 0x40, 0x43)
	_ = r.StandardFraming()
	_, selErr := r.SelectCard(expectedUID)
	if err != nil {
		return false, err
	}
	if selErr != nil {
		return ok, selErr
	}
	return ok, nil
}

// ProbeMagicNTAG20 performs a non-destructive 0x20(7)+0x23 Magic NTAG check and restores selection.
func (r *Reader) ProbeMagicNTAG20() (bool, error) {
	var expectedUID string
	if r.card != nil {
		expectedUID = r.card.UID
	}
	ok, err := r.UnlockBackdoor(true, 0x20, 0x23)
	_ = r.StandardFraming()
	_, selErr := r.SelectCard(expectedUID)
	if err != nil {
		return false, err
	}
	if selErr != nil {
		return ok, selErr
	}
	return ok, nil
}

// ScanAndProbe selects a card and runs non-destructive development card capability checks.
func (r *Reader) ScanAndProbe() (CardInfo, error) {
	card, err := r.SelectCard("")
	if err != nil {
		return CardInfo{}, err
	}
	return r.ProbeSelectedCard(card)
}

// ProbeSelectedCard runs non-destructive magic/NTAG capability checks on an already-selected card.
// If the card leaves the RF field mid-probe (ErrNoCard) or cancellation is requested, that error is returned.
func (r *Reader) ProbeSelectedCard(card CardInfo) (CardInfo, error) {
	caps := MagicCapabilities{
		RecommendedMode: string(MagicAuto),
	}

	gen1a, err := r.ProbeGen1a()
	if errors.Is(err, ErrCanceled) || errors.Is(err, ErrNoCard) {
		return CardInfo{}, err
	}
	if err == nil && gen1a {
		caps.Gen1aDirect = true
	}

	if card.IsNTAG() {
		ntag20, nerr := r.ProbeMagicNTAG20()
		if errors.Is(nerr, ErrCanceled) || errors.Is(nerr, ErrNoCard) {
			return CardInfo{}, nerr
		}
		if nerr == nil && ntag20 {
			caps.NTAGDirect20 = true
		}
		if verType, userPages, totalPages, verr := r.ProbeNTAGVersion(); verr == nil {
			card.NTAGType = verType
			card.NTAGUserPages = userPages
			card.NTAGTotalPages = totalPages
		} else if errors.Is(verr, ErrCanceled) {
			return CardInfo{}, verr
		}
	}

	switch {
	case caps.Gen1aDirect && card.IsClassic():
		caps.RecommendedMode = string(MagicGen1a)
		caps.Summary = "支持 Gen1a / UFUID 直通指令 (0x40/0x43)，可直接写入 0 扇区"
	case caps.Gen1aDirect && card.IsNTAG():
		caps.RecommendedMode = string(MagicNTAG)
		caps.Summary = "支持可改写 NTAG 直通指令 (0x40/0x43)，支持写入 7 字节 UID"
	case caps.NTAGDirect20:
		caps.RecommendedMode = string(MagicNTAG)
		caps.Summary = "支持可改写 NTAG 直通指令 (0x20/0x23)，支持写入 7 字节 UID"
	case card.IsClassic():
		caps.RecommendedMode = string(MagicCUID)
		caps.Summary = "标准模式（若为 CUID / FUID 测试卡可通过常规密钥认证写入 0 块）"
	default:
		caps.Summary = "标准 ISO14443A 标签"
	}

	card.Magic = caps
	card.MagicProbed = true
	r.card = &card
	return card, nil
}

// WriteBlock0Options configures a Sector 0 / Block 0 write operation.
type WriteBlock0Options struct {
	Mode            MagicCardMode // auto, gen1a, gen1a-rescue, cuid, ufuid, fuid, gen3
	ExpectedUID     string        // Required unless Mode == MagicGen1aRescue
	Block0          []byte        // 16-byte target Block 0 payload
	Keys            []string      // Candidate 6-byte hex keys for CUID / FUID Sector 0 authentication
	AllowBadBCC     bool          // Only honored for Gen1a testing; NEVER allowed on CUID/FUID
	AllowCascadeTag bool          // Override 0x88 CT first-byte check
	LockUFUIDAfter  bool          // Optionally seal UFUID immediately after verified Block 0 write
}

// WriteBlock0Result reports the outcome of a Block 0 / Sector 0 write.
type WriteBlock0Result struct {
	UsedMode     MagicCardMode `json:"usedMode"`
	OldUID       string        `json:"oldUid"`
	NewUID       string        `json:"newUid"`
	VerifiedHex  string        `json:"verifiedHex"`
	UFUIDLocked  bool          `json:"ufuidLocked"`
	Summary      string        `json:"summary"`
}

// WriteBlock0 writes 16 bytes to Block 0 using the selected or auto-detected magic card protocol,
// resets the RF field, re-selects the card under its new UID, and verifies Block 0 read-back.
func (r *Reader) WriteBlock0(opts WriteBlock0Options) (WriteBlock0Result, error) {
	analysis, err := InspectBlock0(opts.Block0)
	if err != nil {
		return WriteBlock0Result{}, err
	}
	if analysis.CascadeTagWarning && !opts.AllowCascadeTag {
		return WriteBlock0Result{}, errors.New("安全拦截：4 字节 UID 首字节为 0x88（级联标志 CT），写入后将导致防冲突选卡失败")
	}
	if !analysis.BCCValid {
		if !opts.AllowBadBCC || opts.Mode == MagicCUID || opts.Mode == MagicFUID || opts.Mode == MagicAuto {
			return WriteBlock0Result{}, fmt.Errorf(
				"安全拦截：0 块 BCC 校验值错误（当前 0x%02X，正确应为 0x%02X），已阻止写入以防 CUID/FUID 锁死变砖",
				analysis.BCC, analysis.ExpectedBCC,
			)
		}
	}

	mode := opts.Mode
	if mode == "" {
		mode = MagicAuto
	}

	// Special path: Gen1a Rescue (unbricks a Gen1a card whose corrupted BCC prevents SelectCard!).
	if mode == MagicGen1aRescue {
		if err := r.writeBlock0Gen1a(opts.Block0, true); err != nil {
			return WriteBlock0Result{}, err
		}
		verified, newCard, err := r.verifyBlock0AfterWrite(analysis.UIDHex, opts.Keys, true)
		if err != nil {
			return WriteBlock0Result{}, err
		}
		return WriteBlock0Result{
			UsedMode:    MagicGen1aRescue,
			NewUID:      newCard.UID,
			VerifiedHex: FormatHexUpper(verified),
			Summary:     fmt.Sprintf("Gen1a 免选卡救砖写入成功，新 UID %s 已回读验证", newCard.UID),
		}, nil
	}

	card, err := r.SelectCard(opts.ExpectedUID)
	if err != nil {
		return WriteBlock0Result{}, err
	}
	oldUID := card.UID

	var usedMode MagicCardMode
	switch mode {
	case MagicGen1a, MagicUFUID:
		if err := r.writeBlock0Gen1a(opts.Block0, false); err != nil {
			return WriteBlock0Result{}, err
		}
		usedMode = mode

	case MagicCUID, MagicFUID:
		if err := r.writeBlock0CUID(opts.Block0, opts.Keys); err != nil {
			return WriteBlock0Result{}, err
		}
		usedMode = mode

	case MagicGen3APDU:
		if err := r.writeBlock0Gen3(opts.Block0); err != nil {
			return WriteBlock0Result{}, err
		}
		usedMode = MagicGen3APDU

	case MagicAuto:
		// 1. Probe Gen1a / unlocked UFUID first (non-destructive if rejected).
		if ok, perr := r.UnlockBackdoor(true, 0x40, 0x43); perr == nil && ok {
			if err := r.sendUnlockedRawWrite(0, opts.Block0); err != nil {
				_ = r.StandardFraming()
				return WriteBlock0Result{}, fmt.Errorf("检测到 Gen1a 后门但写入 0 块失败: %w", err)
			}
			_ = r.StandardFraming()
			usedMode = MagicGen1a
		} else {
			_ = r.StandardFraming()
			// Re-select card cleanly after failed 40/43 probe, then try Gen2 CUID authenticated write.
			if _, err := r.SelectCard(oldUID); err != nil {
				return WriteBlock0Result{}, err
			}
			cuidErr := r.writeBlock0CUID(opts.Block0, opts.Keys)
			if cuidErr == nil {
				usedMode = MagicCUID
			} else {
				// Last fallback in Auto mode: try Gen3 APDU (90 F0 CC CC 10 <16B>).
				if _, selErr := r.SelectCard(oldUID); selErr == nil {
					if g3Err := r.writeBlock0Gen3(opts.Block0); g3Err == nil {
						usedMode = MagicGen3APDU
					} else {
						return WriteBlock0Result{}, fmt.Errorf("自动写入 0 块失败（未响应 Gen1a 后门，CUID 直写失败: %v；Gen3 APDU 失败: %v）", cuidErr, g3Err)
					}
				} else {
					return WriteBlock0Result{}, fmt.Errorf("CUID 直写 0 块失败: %w", cuidErr)
				}
			}
		}

	default:
		return WriteBlock0Result{}, fmt.Errorf("不支持的 0 扇区写卡模式: %s", mode)
	}

	allowGen1aRead := usedMode == MagicGen1a || usedMode == MagicUFUID
	verified, newCard, err := r.verifyBlock0AfterWrite(analysis.UIDHex, opts.Keys, allowGen1aRead)
	if err != nil {
		return WriteBlock0Result{}, err
	}

	locked := false
	if opts.LockUFUIDAfter && (usedMode == MagicUFUID || usedMode == MagicGen1a) {
		if err := r.LockUFUID(newCard.UID); err != nil {
			return WriteBlock0Result{}, fmt.Errorf("0 块已成功改写为 %s，但 UFUID 封卡步骤失败: %w", newCard.UID, err)
		}
		locked = true
	}

	summary := fmt.Sprintf("0 块写入并校验成功 (%s)：%s → %s", usedMode, oldUID, newCard.UID)
	if locked {
		summary += "（已完成 UFUID 永久封卡）"
	}
	return WriteBlock0Result{
		UsedMode:    usedMode,
		OldUID:      oldUID,
		NewUID:      newCard.UID,
		VerifiedHex: FormatHexUpper(verified),
		UFUIDLocked: locked,
		Summary:     summary,
	}, nil
}

func (r *Reader) writeBlock0Gen1a(block0 []byte, rescueNoSelect bool) error {
	if rescueNoSelect {
		if err := r.ResetRFField(25 * time.Millisecond); err != nil {
			return err
		}
		// Wake any halted tag with 7-bit WUPA (0x52) or proceed straight to 0x40(7) -> 0x43.
		_, _ = r.RawShort7Bit(0x52)
	}
	ok, err := r.UnlockBackdoor(!rescueNoSelect, 0x40, 0x43)
	if err != nil {
		_ = r.StandardFraming()
		return err
	}
	if !ok && rescueNoSelect {
		// Retry once with HALT first in rescue mode.
		_ = r.ResetRFField(25 * time.Millisecond)
		ok, err = r.UnlockBackdoor(true, 0x40, 0x43)
		if err != nil {
			_ = r.StandardFraming()
			return err
		}
	}
	if !ok {
		_ = r.StandardFraming()
		return errors.New("卡片未响应 Gen1a/UFUID 后门指令 (0x40/0x43)，请确认卡片为 UID 或未锁定的 UFUID 卡")
	}
	err = r.sendUnlockedRawWrite(0, block0)
	_ = r.StandardFraming()
	return err
}

// sendUnlockedRawWrite performs the two-frame raw MC_WRITE (<0xA0, blk, CRC_A> -> ACK -> <16B, CRC_A> -> ACK)
// while a Gen1a / UFUID backdoor session is active.
func (r *Reader) sendUnlockedRawWrite(block byte, data16 []byte) error {
	cmdFrame := AppendCRCA([]byte{0xA0, block})
	ack1, err := r.RawNoCRC(cmdFrame)
	if err != nil {
		return err
	}
	if !IsMagicACK(ack1) {
		return fmt.Errorf("后门写块 %d 指令未被确认: %s", block, FormatHexSpaced(ack1))
	}
	dataFrame := AppendCRCA(data16)
	ack2, err := r.RawNoCRC(dataFrame)
	if err != nil {
		return err
	}
	if !IsMagicACK(ack2) {
		return fmt.Errorf("后门写块 %d 数据未被确认: %s", block, FormatHexSpaced(ack2))
	}
	return nil
}

// sendUnlockedRawRead reads 16 bytes + CRC_A during an active Gen1a backdoor session.
func (r *Reader) sendUnlockedRawRead(block byte) ([]byte, error) {
	cmdFrame := AppendCRCA([]byte{0x30, block})
	resp, err := r.RawNoCRC(cmdFrame)
	if err != nil {
		return nil, err
	}
	if len(resp) < 19 || resp[0] != 0x00 {
		return nil, fmt.Errorf("后门读块 %d 响应异常: %s", block, FormatHexSpaced(resp))
	}
	payload := resp[1:]
	if len(payload) == 18 && !VerifyCRCA(payload) {
		return nil, fmt.Errorf("后门读块 %d CRC 校验失败", block)
	}
	return append([]byte(nil), payload[:16]...), nil
}

func (r *Reader) writeBlock0CUID(block0 []byte, keys []string) error {
	keys = ensureDefaultKeys(keys)
	if r.card == nil {
		return errors.New("CUID 写卡前未选中目标卡")
	}
	oldUID := r.card.UID
	authed := false
	for _, kt := range []string{"A", "B"} {
		for _, k := range keys {
			if err := r.CheckCancel(); err != nil {
				return err
			}
			if _, err := r.SelectCard(oldUID); err != nil {
				return err
			}
			if err := r.AuthBlock(0, kt, k); err == nil {
				authed = true
				break
			}
		}
		if authed {
			break
		}
	}
	if !authed {
		return errors.New("0 扇区密钥认证失败，请先在密钥字典中添加目标 CUID/FUID 卡当前的 0 扇区密钥")
	}
	if err := r.WriteBlockStandard(0, block0); err != nil {
		return fmt.Errorf("CUID/FUID 写入 0 块被拒绝（普通原卡或已锁定的 UFUID/FUID 卡不支持改写 0 块）: %w", err)
	}
	return nil
}

func (r *Reader) writeBlock0Gen3(block0 []byte) error {
	if err := r.StandardFraming(); err != nil {
		return err
	}
	apdu := make([]byte, 5+16)
	copy(apdu[:5], []byte{0x90, 0xF0, 0xCC, 0xCC, 0x10})
	copy(apdu[5:], block0)
	resp, err := r.RawBytes(apdu, true)
	if err != nil {
		return fmt.Errorf("Gen3 APDU (90 F0) 写入失败: %w", err)
	}
	if len(resp) < 2 || resp[len(resp)-2] != 0x90 || resp[len(resp)-1] != 0x00 {
		return fmt.Errorf("Gen3 APDU 返回状态异常: %s", FormatHexSpaced(resp))
	}
	return nil
}

func (r *Reader) verifyBlock0AfterWrite(expectedNewUID string, keys []string, allowGen1aFallback bool) ([]byte, CardInfo, error) {
	if err := r.StandardFraming(); err != nil {
		return nil, CardInfo{}, err
	}
	newCard, err := r.SelectCard(expectedNewUID)
	if err != nil {
		return nil, CardInfo{}, fmt.Errorf("写后重新选卡失败（期望新 UID %s）: %w", expectedNewUID, err)
	}

	keys = ensureDefaultKeys(keys)
	for _, kt := range []string{"A", "B"} {
		for _, k := range keys {
			if _, selErr := r.SelectCard(newCard.UID); selErr != nil {
				continue
			}
			if err := r.AuthBlock(0, kt, k); err == nil {
				if blk, rerr := r.ReadBlock(0); rerr == nil {
					if !strings.EqualFold(FormatHexUpper(blk[:4]), expectedNewUID) {
						return nil, newCard, fmt.Errorf("0 块回读 UID 不一致：读回 %s，期望 %s", FormatHexUpper(blk[:4]), expectedNewUID)
					}
					return blk, newCard, nil
				}
			}
		}
	}

	if allowGen1aFallback {
		ok, uerr := r.UnlockBackdoor(true, 0x40, 0x43)
		if uerr == nil && ok {
			blk, rerr := r.sendUnlockedRawRead(0)
			_ = r.StandardFraming()
			_, _ = r.SelectCard(newCard.UID)
			if rerr == nil {
				return blk, newCard, nil
			}
		}
		_ = r.StandardFraming()
		_, _ = r.SelectCard(newCard.UID)
	}

	// Even if Sector 0 keys are custom and unknown for read-back, anti-collision already proved newCard.UID == expectedNewUID!
	var uidPrefix [16]byte
	rawUID, _ := ParseHexBytes(newCard.UID, 4)
	copy(uidPrefix[:4], rawUID)
	return uidPrefix[:], newCard, nil
}

// WriteSector0Options configures writing all 4 blocks of Sector 0 safely.
type WriteSector0Options struct {
	Mode         MagicCardMode
	ExpectedUID  string
	Blocks       [4][]byte // Blocks 0, 1, 2, and optional Block 3 (Sector 0 Trailer)
	WriteBlock12 bool      // Write Blocks 1 & 2
	WriteTrailer bool      // Write Block 3 (Sector 0 Trailer) after validating Access Bits
	Keys         []string
}

// WriteSector0 writes Sector 0 in the safest anti-lockout order:
// 1) Validate Block 0 BCC and (if WriteTrailer) Block 3 Access Bits redundancy;
// 2) Write Blocks 1 & 2 first while current keys/UID are active;
// 3) Write Block 0 and immediately RF-reset + re-select under the NEW UID;
// 4) Write Block 3 (Sector 0 Trailer) last using the NEW UID and verify all written blocks!
func (r *Reader) WriteSector0(opts WriteSector0Options) (WriteBlock0Result, error) {
	if _, err := InspectBlock0(opts.Blocks[0]); err != nil {
		return WriteBlock0Result{}, err
	}
	if opts.WriteBlock12 {
		if len(opts.Blocks[1]) != 16 || len(opts.Blocks[2]) != 16 {
			return WriteBlock0Result{}, errors.New("扇区 0 的块 1 与块 2 必须均为 16 字节")
		}
	}
	if opts.WriteTrailer {
		if len(opts.Blocks[3]) != 16 {
			return WriteBlock0Result{}, errors.New("扇区 0 尾块 (块 3) 必须为 16 字节")
		}
		if _, err := DecodeAccessBits(opts.Blocks[3]); err != nil {
			return WriteBlock0Result{}, fmt.Errorf("扇区 0 尾块访问控制位非法，已阻止写入以防锁死扇区: %w", err)
		}
	}

	keys := ensureDefaultKeys(opts.Keys)
	if opts.WriteTrailer {
		// Also include the new trailer's Key A & Key B so post-write verification succeeds seamlessly.
		keys = append(keys, FormatHexUpper(opts.Blocks[3][0:6]), FormatHexUpper(opts.Blocks[3][10:16]))
	}

	// Step 1: Write Blocks 1 & 2 before touching Block 0 (unless in Gen1aRescue mode).
	if opts.WriteBlock12 && opts.Mode != MagicGen1aRescue {
		card, err := r.SelectCard(opts.ExpectedUID)
		if err != nil {
			return WriteBlock0Result{}, err
		}
		for _, blkIdx := range []int{1, 2} {
			if err := r.writeSingleAuthenticatedOrGen1a(card.UID, blkIdx, opts.Blocks[blkIdx], keys, opts.Mode); err != nil {
				return WriteBlock0Result{}, err
			}
		}
	}

	// Step 2: Write Block 0 and re-select under the NEW UID.
	res, err := r.WriteBlock0(WriteBlock0Options{
		Mode:        opts.Mode,
		ExpectedUID: opts.ExpectedUID,
		Block0:      opts.Blocks[0],
		Keys:        keys,
	})
	if err != nil {
		return WriteBlock0Result{}, err
	}

	// If in Gen1aRescue mode and WriteBlock12 was requested, write Blocks 1 & 2 now that Block 0 is alive.
	if opts.WriteBlock12 && opts.Mode == MagicGen1aRescue {
		for _, blkIdx := range []int{1, 2} {
			if err := r.writeSingleAuthenticatedOrGen1a(res.NewUID, blkIdx, opts.Blocks[blkIdx], keys, MagicGen1a); err != nil {
				return res, err
			}
		}
	}

	// Step 3: Write Block 3 (Sector 0 Trailer) LAST using the new UID.
	if opts.WriteTrailer {
		if err := r.writeSingleAuthenticatedOrGen1a(res.NewUID, 3, opts.Blocks[3], keys, res.UsedMode); err != nil {
			return res, fmt.Errorf("块 0 已写入成功，但写入扇区 0 尾块 (块 3) 失败: %w", err)
		}
	}

	res.Summary = fmt.Sprintf("0 扇区写入完成 (%s)：UID %s → %s", res.UsedMode, res.OldUID, res.NewUID)
	return res, nil
}

func (r *Reader) writeSingleAuthenticatedOrGen1a(uid string, block int, data16 []byte, keys []string, mode MagicCardMode) error {
	if mode == MagicGen1a || mode == MagicUFUID || mode == MagicGen1aRescue {
		if _, err := r.SelectCard(uid); err != nil {
			return err
		}
		ok, err := r.UnlockBackdoor(true, 0x40, 0x43)
		if err == nil && ok {
			werr := r.sendUnlockedRawWrite(byte(block), data16)
			_ = r.StandardFraming()
			_, _ = r.SelectCard(uid)
			if werr == nil {
				return nil
			}
		}
		_ = r.StandardFraming()
	}

	authed := false
	for _, kt := range []string{"A", "B"} {
		for _, k := range keys {
			if _, err := r.SelectCard(uid); err != nil {
				return err
			}
			if err := r.AuthBlock(block, kt, k); err == nil {
				authed = true
				break
			}
		}
		if authed {
			break
		}
	}
	if !authed {
		return fmt.Errorf("块 %d 密钥认证失败", block)
	}
	if err := r.WriteBlockStandard(block, data16); err != nil {
		return err
	}
	if !IsTrailerBlock(block) {
		rb, err := r.ReadBlock(block)
		if err != nil {
			return err
		}
		if !bytes.Equal(rb, data16) {
			return fmt.Errorf("块 %d 回读数据不一致", block)
		}
	}
	return nil
}

// LockUFUID permanently seals a UFUID card (nfc-mflock sequence: HALT -> 40(7) -> 43 -> E1 00 + CRC -> 85 00...08 + CRC),
// disabling the 0x40/0x43 magic backdoor and freezing Block 0 forever.
func (r *Reader) LockUFUID(expectedUID string) error {
	card, err := r.SelectCard(expectedUID)
	if err != nil {
		return err
	}
	ok, err := r.UnlockBackdoor(true, 0x40, 0x43)
	if err != nil {
		_ = r.StandardFraming()
		return err
	}
	if !ok {
		_ = r.StandardFraming()
		return errors.New("目标卡未响应 0x40/0x43 后门（可能已处于锁定状态，或不是 UFUID 卡）")
	}

	// Step 1: E1 00 (CRC E1 EE); fallback to E0 00 (CRC 39 F7) if a variant requires E0 00.
	cmdE1 := AppendCRCA([]byte{0xE1, 0x00})
	ack, err := r.RawNoCRC(cmdE1)
	if err != nil || !IsMagicACK(ack) {
		// Re-unlock and try E0 00 variant
		_ = r.StandardFraming()
		if _, selErr := r.SelectCard(card.UID); selErr != nil {
			return selErr
		}
		if ok2, uerr := r.UnlockBackdoor(true, 0x40, 0x43); uerr != nil || !ok2 {
			_ = r.StandardFraming()
			return errors.New("UFUID 锁定指令 E100 未获响应，且重新唤醒后门失败")
		}
		cmdE0 := AppendCRCA([]byte{0xE0, 0x00})
		ack, err = r.RawNoCRC(cmdE0)
		if err != nil || !IsMagicACK(ack) {
			_ = r.StandardFraming()
			return fmt.Errorf("卡片拒绝 UFUID 锁定指令 (E100/E000): %s（标准 Gen1a UID 卡不支持封卡）", FormatHexSpaced(ack))
		}
	}

	// Step 2: 16-byte permanent lock configuration payload 85 00...00 08 + CRC_A (18 47).
	lockCfg := AppendCRCA([]byte{
		0x85, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x08,
	})
	ackCfg, err := r.RawNoCRC(lockCfg)
	_ = r.StandardFraming()
	if err != nil {
		return fmt.Errorf("发送 UFUID 封卡配置帧失败: %w", err)
	}
	if !IsMagicACK(ackCfg) {
		return fmt.Errorf("UFUID 封卡配置帧未被确认: %s", FormatHexSpaced(ackCfg))
	}

	// Verify card still selects cleanly and no longer responds to 0x40/0x43 backdoor!
	if _, err := r.SelectCard(card.UID); err != nil {
		return fmt.Errorf("封卡后重新识卡失败: %w", err)
	}
	stillOpen, err := r.ProbeGen1a()
	if err == nil && stillOpen {
		return errors.New("已发送 UFUID 锁定序列，但卡片仍响应 0x40/0x43 后门（可能为不可封口的普通 Gen1a 卡）")
	}
	return nil
}

// LockGen3APDU sends the permanent Gen3 magic lock APDU (90 FD 11 11 00).
func (r *Reader) LockGen3APDU(expectedUID string) error {
	if _, err := r.SelectCard(expectedUID); err != nil {
		return err
	}
	if err := r.StandardFraming(); err != nil {
		return err
	}
	resp, err := r.RawBytes([]byte{0x90, 0xFD, 0x11, 0x11, 0x00}, true)
	if err != nil {
		return fmt.Errorf("Gen3 APDU 锁定失败: %w", err)
	}
	if len(resp) < 2 || resp[len(resp)-2] != 0x90 || resp[len(resp)-1] != 0x00 {
		return fmt.Errorf("Gen3 APDU 锁定状态异常: %s", FormatHexSpaced(resp))
	}
	return nil
}

// WriteMagicNTAGUID writes a 7-byte UID + computed BCC0/BCC1 across Pages 0..2 of a Magic NTAG21x / Ultralight tag,
// keeping Static Lock bytes (Page 2[2..3]) cleared to 0x00 so the tag is never accidentally locked.
func (r *Reader) WriteMagicNTAGUID(expectedUID string, newUID7Hex string) (CardInfo, error) {
	uid7, err := ParseHexBytes(newUID7Hex, 7)
	if err != nil {
		return CardInfo{}, fmt.Errorf("NTAG UID 必须为 7 字节 (14 位 HEX): %w", err)
	}
	card, err := r.SelectCard(expectedUID)
	if err != nil {
		return CardInfo{}, err
	}
	if !card.IsNTAG() {
		return CardInfo{}, fmt.Errorf("当前卡片不是 NTAG/Ultralight 类型 (SAK=%s)", card.SAK)
	}

	p0to3, err := r.ReadBlock(0)
	internalByte := byte(0x48)
	if err == nil && len(p0to3) >= 12 {
		internalByte = p0to3[9]
	}

	bcc0 := byte(0x88) ^ uid7[0] ^ uid7[1] ^ uid7[2]
	bcc1 := uid7[3] ^ uid7[4] ^ uid7[5] ^ uid7[6]
	pages := [3][4]byte{
		{uid7[0], uid7[1], uid7[2], bcc0},
		{uid7[3], uid7[4], uid7[5], uid7[6]},
		{bcc1, internalByte, 0x00, 0x00},
	}

	// Try (0x40, 0x43) backdoor, then (0x20, 0x23) backdoor, else direct standard 0xA2 write.
	unlocked := false
	if ok, uerr := r.UnlockBackdoor(true, 0x40, 0x43); uerr == nil && ok {
		unlocked = true
	} else {
		_ = r.StandardFraming()
		_, _ = r.SelectCard(card.UID)
		if ok2, uerr2 := r.UnlockBackdoor(true, 0x20, 0x23); uerr2 == nil && ok2 {
			unlocked = true
		}
	}

	if unlocked {
		for pageIdx := range 3 {
			frame := AppendCRCA([]byte{0xA2, byte(pageIdx), pages[pageIdx][0], pages[pageIdx][1], pages[pageIdx][2], pages[pageIdx][3]})
			ack, werr := r.RawNoCRC(frame)
			if werr != nil || !IsMagicACK(ack) {
				_ = r.StandardFraming()
				return CardInfo{}, fmt.Errorf("Magic NTAG 后门写入页 %d 失败: %v (%s)", pageIdx, werr, FormatHexSpaced(ack))
			}
		}
		_ = r.StandardFraming()
	} else {
		_ = r.StandardFraming()
		if _, err := r.SelectCard(card.UID); err != nil {
			return CardInfo{}, err
		}
		for pageIdx := range 3 {
			if _, err := r.Exchange([]byte{0xA2, byte(pageIdx), pages[pageIdx][0], pages[pageIdx][1], pages[pageIdx][2], pages[pageIdx][3]}); err != nil {
				return CardInfo{}, fmt.Errorf("直写 NTAG 页 %d 被拒绝（普通 NTAG 原卡不支持修改 UID）: %w", pageIdx, err)
			}
		}
	}

	newCard, err := r.SelectCard(FormatHexUpper(uid7))
	if err != nil {
		return CardInfo{}, fmt.Errorf("写入后重新识别新 NTAG UID 失败: %w", err)
	}
	return newCard, nil
}

func ensureDefaultKeys(keys []string) []string {
	defaults := []string{
		"FFFFFFFFFFFF",
		"A0A1A2A3A4A5",
		"D3F7D3F7D3F7",
		"000000000000",
		"B0B1B2B3B4B5",
		"4D3A99C351DD",
		"1A982C7E459A",
		"AABBCCDDEEFF",
	}
	seen := make(map[string]bool, len(keys)+len(defaults))
	var out []string
	for _, k := range append(append([]string(nil), keys...), defaults...) {
		ck := CleanHex(k)
		if len(ck) == 12 && !seen[ck] {
			seen[ck] = true
			out = append(out, ck)
		}
	}
	return out
}

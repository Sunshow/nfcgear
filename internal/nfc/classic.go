package nfc

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
)

// WriteClassicOptions configures writing blocks (including optional Block 0 and trailers) to a MIFARE Classic card.
type WriteClassicOptions struct {
	Doc            *CardDocument
	BlockIndices   []int         // Specific blocks to write; if empty, writes all non-null blocks matching flags
	ExpectedUID    string        // Target card's current UID before writing
	Keys           []string      // Candidate keys for authenticating target sectors
	IncludeBlock0  bool          // Write Block 0 (UID / Manufacturer block)
	Block0Mode     MagicCardMode // auto, gen1a, cuid, ufuid, fuid, gen3
	WriteTrailers  bool          // Allow writing sector trailers (keys + access bits)
	LockUFUIDAfter bool          // Permanently lock UFUID after 100% verified write
}

// WriteClassicResult summarizes a MIFARE Classic write / clone session.
type WriteClassicResult struct {
	WrittenBlocks int           `json:"writtenBlocks"`
	TotalSelected int           `json:"totalSelected"`
	Block0Written bool          `json:"block0Written"`
	Block0Mode    MagicCardMode `json:"block0Mode,omitempty"`
	OldUID        string        `json:"oldUid"`
	FinalUID      string        `json:"finalUid"`
	UFUIDLocked   bool          `json:"ufuidLocked"`
	Summary       string        `json:"summary"`
}

// ReadClassic reads a MIFARE Classic Mini/1K/2K/4K card using a dictionary of candidate keys.
// If useGen1aIfAvailable is true and the card responds to 0x40/0x43, unread blocks (and unmasked keys)
// are completed directly via the Gen1a backdoor.
func (r *Reader) ReadClassic(keys []string, requestedBlocks int, useGen1aIfAvailable bool, progress func(pct float64, msg string)) (*CardDocument, error) {
	keys = ensureDefaultKeys(keys)
	card, err := r.SelectCard("")
	if err != nil {
		return nil, err
	}
	totalBlocks := requestedBlocks
	if totalBlocks <= 0 {
		totalBlocks = card.ClassicBlocks
	}
	if totalBlocks == 0 {
		return nil, fmt.Errorf("当前卡片 (%s, SAK=%s) 不是 MIFARE Classic 架构", card.Family, card.SAK)
	}
	numSectors, err := NumSectors(totalBlocks)
	if err != nil {
		return nil, err
	}
	if card.ClassicBlocks > 0 && totalBlocks > card.ClassicBlocks {
		return nil, fmt.Errorf("请求读取 %d 块超出目标卡片容量 (%d 块)", totalBlocks, card.ClassicBlocks)
	}

	doc, err := NewEmptyDocument(totalBlocks)
	if err != nil {
		return nil, err
	}
	doc.BindCard(card)
	doc.Notes["source"] = "live"

	// Put previously successful keys at the front for subsequent sectors (huge speedup on real cards).
	hotKeys := append([]string(nil), keys...)
	promoteKey := func(k string) {
		idx := slices.Index(hotKeys, k)
		if idx > 0 {
			copy(hotKeys[1:idx+1], hotKeys[0:idx])
			hotKeys[0] = k
		}
	}

	cardActive := true
	ensureSelected := func() error {
		if !cardActive {
			if _, serr := r.SelectCard(card.UID); serr != nil {
				return serr
			}
			cardActive = true
		}
		return nil
	}

	for s := range numSectors {
		if err := r.CheckCancel(); err != nil {
			return nil, err
		}
		firstBlk, countBlk, _ := SectorBlockRange(s)
		trailerBlk := firstBlk + countBlk - 1
		sk := SectorKeys{}

		for _, keyType := range []string{"A", "B"} {
			for _, candidate := range append([]string(nil), hotKeys...) {
				if err := r.CheckCancel(); err != nil {
					return nil, err
				}
				if err := ensureSelected(); err != nil {
					return nil, err
				}
				authErr := r.AuthBlock(firstBlk, keyType, candidate)
				if authErr != nil {
					// Re-select and retry once if previous sector left hardware Crypto1 active on a picky clone chip.
					cardActive = false
					if err := ensureSelected(); err != nil {
						return nil, err
					}
					authErr = r.AuthBlock(firstBlk, keyType, candidate)
					if authErr != nil {
						cardActive = false
						continue
					}
				}

				if keyType == "A" {
					sk.KeyA = candidate
				} else {
					sk.KeyB = candidate
				}
				promoteKey(candidate)

				for b := firstBlk; b < firstBlk+countBlk; b++ {
					if doc.Blocks[b] != "" {
						continue
					}
					data, rerr := r.ReadBlock(b)
					if rerr == nil {
						doc.Blocks[b] = FormatHexUpper(data)
					} else {
						cardActive = false
						if ensureSelected() == nil && r.AuthBlock(firstBlk, keyType, candidate) == nil {
							cardActive = true
							if data2, rerr2 := r.ReadBlock(b); rerr2 == nil {
								doc.Blocks[b] = FormatHexUpper(data2)
							}
						} else {
							cardActive = false
							break
						}
					}
				}
				break
			}
		}

		// Patch verified Key A / Key B into the in-memory trailer block (hardware reads Key A as zeros).
		if doc.Blocks[trailerBlk] != "" {
			if raw, perr := ParseHexBytes(doc.Blocks[trailerBlk], 16); perr == nil {
				if sk.KeyA != "" {
					ka, _ := ParseHexBytes(sk.KeyA, 6)
					copy(raw[0:6], ka)
				}
				if sk.KeyB != "" {
					kb, _ := ParseHexBytes(sk.KeyB, 6)
					copy(raw[10:16], kb)
				}
				doc.Blocks[trailerBlk] = FormatHexUpper(raw)
			}
		}
		doc.SetSectorKeys(s, sk)

		readInSector := 0
		for b := firstBlk; b < firstBlk+countBlk; b++ {
			if doc.Blocks[b] != "" {
				readInSector++
			}
		}
		if progress != nil {
			pct := float64(s+1) / float64(numSectors)
			progress(pct, fmt.Sprintf("扇区 %02d/%02d：读取 %d/%d 块 (%s)", s, numSectors-1, readInSector, countBlk, sk.StatusLabel()))
		}
	}

	// Optional Gen1a backdoor completion for unread blocks / unmasked keys!
	if useGen1aIfAvailable && doc.KnownBlockCount() < totalBlocks {
		if _, selErr := r.SelectCard(card.UID); selErr == nil {
			if ok, uerr := r.UnlockBackdoor(true, 0x40, 0x43); uerr == nil && ok {
				for b := range totalBlocks {
					if err := r.CheckCancel(); err != nil {
						_ = r.StandardFraming()
						return nil, err
					}
					if doc.Blocks[b] != "" && !IsTrailerBlock(b) {
						continue
					}
					if raw, rerr := r.sendUnlockedRawRead(byte(b)); rerr == nil {
						doc.Blocks[b] = FormatHexUpper(raw)
						if IsTrailerBlock(b) {
							sec, _ := SectorOfBlock(b)
							cur := doc.GetSectorKeys(sec)
							if cur.KeyA == "" {
								cur.KeyA = FormatHexUpper(raw[0:6])
							}
							if cur.KeyB == "" {
								cur.KeyB = FormatHexUpper(raw[10:16])
							}
							doc.SetSectorKeys(sec, cur)
						}
					}
				}
				_ = r.StandardFraming()
				_, _ = r.SelectCard(card.UID)
				if progress != nil {
					progress(1.0, "已通过 Gen1a 后门补齐全部未读块与尾块密钥")
				}
			} else {
				_ = r.StandardFraming()
				_, _ = r.SelectCard(card.UID)
			}
		}
	}

	return doc, nil
}

// WriteClassic writes selected blocks (or full dump, optionally including Block 0 and Sector Trailers)
// in strict anti-lockout order with read-back verification on every block.
func (r *Reader) WriteClassic(opts WriteClassicOptions, progress func(pct float64, msg string)) (WriteClassicResult, error) {
	if opts.Doc == nil {
		return WriteClassicResult{}, errors.New("待写入卡片数据为空")
	}
	if err := opts.Doc.Validate(); err != nil {
		return WriteClassicResult{}, err
	}

	card, err := r.SelectCard(opts.ExpectedUID)
	if err != nil {
		return WriteClassicResult{}, err
	}
	if card.ClassicBlocks > 0 && len(opts.Doc.Blocks) > card.ClassicBlocks {
		return WriteClassicResult{}, fmt.Errorf("转储容量 (%d 块) 超过目标卡容量 (%d 块)", len(opts.Doc.Blocks), card.ClassicBlocks)
	}

	// Build block list if caller didn't pass explicit indices.
	indices := append([]int(nil), opts.BlockIndices...)
	if len(indices) == 0 {
		for i, hexBlk := range opts.Doc.Blocks {
			if hexBlk == "" {
				continue
			}
			if i == 0 && !opts.IncludeBlock0 {
				continue
			}
			if IsTrailerBlock(i) && !opts.WriteTrailers {
				continue
			}
			indices = append(indices, i)
		}
	} else if opts.IncludeBlock0 && !slices.Contains(indices, 0) && opts.Doc.Blocks[0] != "" {
		indices = append(indices, 0)
	}
	slices.Sort(indices)
	indices = slices.Compact(indices)
	if len(indices) == 0 {
		return WriteClassicResult{}, errors.New("没有选中任何待写入的数据块")
	}

	// Preflight validation BEFORE writing a single byte to the physical card!
	wantBlock0 := false
	var sector1PlusData []int
	var sector1PlusTrailers []int
	var sector0Data []int // blocks 1, 2
	wantSector0Trailer := false

	for _, b := range indices {
		if b < 0 || b >= len(opts.Doc.Blocks) {
			return WriteClassicResult{}, fmt.Errorf("块号 %d 越界", b)
		}
		if opts.Doc.Blocks[b] == "" {
			return WriteClassicResult{}, fmt.Errorf("块 %d 数据为空/未知，无法写入", b)
		}
		raw, perr := ParseHexBytes(opts.Doc.Blocks[b], 16)
		if perr != nil {
			return WriteClassicResult{}, fmt.Errorf("块 %d 数据错误: %w", b, perr)
		}
		if b == 0 {
			if !opts.IncludeBlock0 {
				return WriteClassicResult{}, errors.New("已选中块 0，请勾选「允许写入 0 扇区 0 块 (UID)」确认选项")
			}
			b0, berr := InspectBlock0(raw)
			if berr != nil {
				return WriteClassicResult{}, berr
			}
			if !b0.BCCValid {
				return WriteClassicResult{}, fmt.Errorf("块 0 BCC 校验错误 (当前 0x%02X，应为 0x%02X)，请先修正 BCC", b0.BCC, b0.ExpectedBCC)
			}
			if b0.CascadeTagWarning {
				return WriteClassicResult{}, errors.New("块 0 首字节不能为 0x88 (级联标志 CT)")
			}
			wantBlock0 = true
			continue
		}
		if IsTrailerBlock(b) {
			if !opts.WriteTrailers {
				return WriteClassicResult{}, fmt.Errorf("块 %d 为扇区尾块，未开启「允许写入密钥与访问控制位」", b)
			}
			sec, _ := SectorOfBlock(b)
			if opts.Doc.Notes["source"] == "live" && !opts.Doc.TrailerKeysKnown(sec) {
				return WriteClassicResult{}, fmt.Errorf("扇区 %d 存在未验证的隐藏密钥，禁止直接写回尾块以防锁卡", sec)
			}
			if _, aerr := DecodeAccessBits(raw); aerr != nil {
				return WriteClassicResult{}, fmt.Errorf("扇区 %d 尾块 (块 %d) 访问位冗余校验失败: %w", sec, b, aerr)
			}
			if b == 3 {
				wantSector0Trailer = true
			} else {
				sector1PlusTrailers = append(sector1PlusTrailers, b)
			}
			continue
		}
		if b == 1 || b == 2 {
			sector0Data = append(sector0Data, b)
		} else {
			sector1PlusData = append(sector1PlusData, b)
		}
	}

	// Merge candidate keys with any keys present in the source document so re-runs / verifications succeed!
	allKeys := append([]string(nil), opts.Keys...)
	allKeys = append(allKeys, opts.Doc.AllKnownKeys()...)
	allKeys = ensureDefaultKeys(allKeys)

	// Ordered execution list:
	// 1. Sectors 1..N data blocks
	// 2. Sectors 1..N trailer blocks
	// 3. Sector 0 data blocks (1, 2)
	// 4. Sector 0 Block 0 (UID change + RF reset + re-select new UID!)
	// 5. Sector 0 Trailer (Block 3) under final UID!
	orderedStandard := make([]int, 0, len(indices))
	orderedStandard = append(orderedStandard, sector1PlusData...)
	orderedStandard = append(orderedStandard, sector1PlusTrailers...)
	orderedStandard = append(orderedStandard, sector0Data...)

	totalSteps := len(indices)
	doneSteps := 0
	activeUID := card.UID
	res := WriteClassicResult{
		TotalSelected: totalSteps,
		OldUID:        card.UID,
		FinalUID:      card.UID,
	}

	writeOneNormal := func(b int) error {
		if err := r.CheckCancel(); err != nil {
			return err
		}
		raw, _ := ParseHexBytes(opts.Doc.Blocks[b], 16)
		authed := false
		for _, kt := range []string{"A", "B"} {
			for _, k := range allKeys {
				if _, serr := r.SelectCard(activeUID); serr != nil {
					return serr
				}
				if r.AuthBlock(b, kt, k) == nil {
					if r.WriteBlockStandard(b, raw) == nil {
						authed = true
						break
					}
				}
			}
			if authed {
				break
			}
		}
		if !authed {
			// Fallback: if card is a Gen1a magic card with restrictive ACLs on a sector, write via 0x40/0x43 backdoor!
			if _, serr := r.SelectCard(activeUID); serr == nil {
				if ok, uerr := r.UnlockBackdoor(true, 0x40, 0x43); uerr == nil && ok {
					werr := r.sendUnlockedRawWrite(byte(b), raw)
					_ = r.StandardFraming()
					_, _ = r.SelectCard(activeUID)
					if werr == nil {
						authed = true
					}
				} else {
					_ = r.StandardFraming()
				}
			}
		}
		if !authed {
			return fmt.Errorf("块 %d 认证或写入失败（已完成 %d/%d 块）", b, doneSteps, totalSteps)
		}

		// Read-back verification
		if IsTrailerBlock(b) {
			newKeyA := FormatHexUpper(raw[0:6])
			newKeyB := FormatHexUpper(raw[10:16])
			allKeys = ensureDefaultKeys(append([]string{newKeyA, newKeyB}, allKeys...))
			if _, serr := r.SelectCard(activeUID); serr != nil {
				return serr
			}
			if r.AuthBlock(b, "A", newKeyA) == nil {
				rb, rerr := r.ReadBlock(b)
				if rerr != nil || !bytes.Equal(rb[6:9], raw[6:9]) {
					return fmt.Errorf("尾块 %d 访问控制位回读不一致", b)
				}
			} else if _, serr2 := r.SelectCard(activeUID); serr2 == nil && r.AuthBlock(b, "B", newKeyB) == nil {
				rb, rerr := r.ReadBlock(b)
				if rerr != nil || !bytes.Equal(rb[6:9], raw[6:9]) {
					return fmt.Errorf("尾块 %d 访问控制位回读不一致", b)
				}
			} else {
				return fmt.Errorf("尾块 %d 写入后无法使用新密钥验证", b)
			}
		} else {
			rb, rerr := r.ReadBlock(b)
			if rerr != nil {
				// Re-auth once and read back
				if _, serr := r.SelectCard(activeUID); serr == nil {
					for _, kt := range []string{"A", "B"} {
						for _, k := range allKeys {
							if r.AuthBlock(b, kt, k) == nil {
								rb, rerr = r.ReadBlock(b)
								break
							}
							_, _ = r.SelectCard(activeUID)
						}
						if rerr == nil {
							break
						}
					}
				}
			}
			if rerr != nil || !bytes.Equal(rb, raw) {
				return fmt.Errorf("块 %d 回读校验失败", b)
			}
		}

		doneSteps++
		res.WrittenBlocks = doneSteps
		if progress != nil {
			progress(float64(doneSteps)/float64(totalSteps), fmt.Sprintf("块 %03d 写入并回读校验通过 (%d/%d)", b, doneSteps, totalSteps))
		}
		return nil
	}

	for _, b := range orderedStandard {
		if err := writeOneNormal(b); err != nil {
			return res, err
		}
	}

	if wantBlock0 {
		if err := r.CheckCancel(); err != nil {
			return res, err
		}
		raw0, _ := ParseHexBytes(opts.Doc.Blocks[0], 16)
		mode := opts.Block0Mode
		if mode == "" {
			mode = MagicAuto
		}
		b0Res, b0Err := r.WriteBlock0(WriteBlock0Options{
			Mode:        mode,
			ExpectedUID: activeUID,
			Block0:      raw0,
			Keys:        allKeys,
		})
		if b0Err != nil {
			return res, fmt.Errorf("写入 0 块失败（其余 %d 块已写入）: %w", doneSteps, b0Err)
		}
		activeUID = b0Res.NewUID
		res.Block0Written = true
		res.Block0Mode = b0Res.UsedMode
		res.FinalUID = b0Res.NewUID
		doneSteps++
		res.WrittenBlocks = doneSteps
		if progress != nil {
			progress(float64(doneSteps)/float64(totalSteps), fmt.Sprintf("0 块写入成功 (%s)：UID %s → %s", b0Res.UsedMode, res.OldUID, res.FinalUID))
		}
	}

	if wantSector0Trailer {
		if err := writeOneNormal(3); err != nil {
			return res, err
		}
	}

	if opts.LockUFUIDAfter {
		if err := r.LockUFUID(activeUID); err != nil {
			return res, fmt.Errorf("数据已全部写入 (%d 块)，但 UFUID 永久封卡失败: %w", doneSteps, err)
		}
		res.UFUIDLocked = true
	}

	res.Summary = fmt.Sprintf("成功写入并校验 %d/%d 块（最终 UID: %s）", res.WrittenBlocks, res.TotalSelected, res.FinalUID)
	if res.Block0Written {
		res.Summary += fmt.Sprintf(" · 0 块模式: %s", res.Block0Mode)
	}
	if res.UFUIDLocked {
		res.Summary += " · UFUID 已永久封卡"
	}
	return res, nil
}

// FormatClassic zeroes all user data blocks (keeping Block 0 untouched) and resets every sector trailer
// to factory transport defaults (KeyA=FFFFFFFFFFFF, Access=FF078069, KeyB=FFFFFFFFFFFF), trying both Key A & Key B.
func (r *Reader) FormatClassic(expectedUID string, keys []string, progress func(pct float64, msg string)) (int, error) {
	keys = ensureDefaultKeys(keys)
	card, err := r.SelectCard(expectedUID)
	if err != nil {
		return 0, err
	}
	if !card.IsClassic() {
		return 0, fmt.Errorf("当前卡片 (%s) 不支持 MIFARE Classic 格式化", card.Family)
	}
	numSectors, err := NumSectors(card.ClassicBlocks)
	if err != nil {
		return 0, err
	}

	zeroBlock := make([]byte, 16)
	defaultTrailer := []byte{
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0x07, 0x80, 0x69,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	}

	formattedSectors := 0
	for s := range numSectors {
		if err := r.CheckCancel(); err != nil {
			return formattedSectors, err
		}
		firstBlk, countBlk, _ := SectorBlockRange(s)
		trailerBlk := firstBlk + countBlk - 1

		sectorDone := false
		// Try authenticating with Key A and Key B (Key B is often required when custom ACLs restrict trailer writes).
		for _, kt := range []string{"A", "B"} {
			for _, k := range keys {
				if _, serr := r.SelectCard(card.UID); serr != nil {
					return formattedSectors, serr
				}
				if r.AuthBlock(trailerBlk, kt, k) != nil {
					continue
				}
				// Write zero data blocks first (skipping Block 0).
				allDataOK := true
				for b := firstBlk; b < trailerBlk; b++ {
					if b == 0 {
						continue
					}
					if r.WriteBlockStandard(b, zeroBlock) != nil {
						allDataOK = false
						break
					}
				}
				if err := r.WriteBlockStandard(trailerBlk, defaultTrailer); err == nil && allDataOK {
					sectorDone = true
					break
				}
			}
			if sectorDone {
				break
			}
		}

		// Gen1a backdoor fallback for locked sectors on UID magic cards!
		if !sectorDone {
			if _, serr := r.SelectCard(card.UID); serr == nil {
				if ok, uerr := r.UnlockBackdoor(true, 0x40, 0x43); uerr == nil && ok {
					okAll := true
					for b := firstBlk; b < trailerBlk; b++ {
						if b == 0 {
							continue
						}
						if r.sendUnlockedRawWrite(byte(b), zeroBlock) != nil {
							okAll = false
							break
						}
					}
					if okAll && r.sendUnlockedRawWrite(byte(trailerBlk), defaultTrailer) == nil {
						sectorDone = true
					}
					_ = r.StandardFraming()
					_, _ = r.SelectCard(card.UID)
				} else {
					_ = r.StandardFraming()
				}
			}
		}

		if sectorDone {
			formattedSectors++
		}
		if progress != nil {
			status := "已恢复出厂默认"
			if !sectorDone {
				status = "密钥未知或写保护"
			}
			progress(float64(s+1)/float64(numSectors), fmt.Sprintf("扇区 %02d/%02d：%s", s, numSectors-1, status))
		}
	}

	if formattedSectors == 0 {
		return 0, errors.New("所有扇区均格式化失败，请确认密钥字典中包含该卡当前密钥")
	}
	return formattedSectors, nil
}

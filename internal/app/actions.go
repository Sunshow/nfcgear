package app

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"nfcgear/internal/nfc"
)

var dumpFileFilters = []mygo.FileFilter{
	{Name: "NFC 卡片转储", Extensions: []string{"json", "mfd", "bin", "dump", "mct", "eml", "txt"}},
	{Name: "JSON 转储 (保留未知块)", Extensions: []string{"json"}},
	{Name: "二进制转储 (MFD/BIN/DUMP)", Extensions: []string{"mfd", "bin", "dump"}},
	{Name: "文本转储 (MCT/EML)", Extensions: []string{"mct", "eml", "txt"}},
}

// ActionToggleWatch starts or stops resident continuous card detection mode.
func (a *App) ActionToggleWatch() {
	a.taskMu.Lock()
	watching := a.watchingEnabled
	a.taskMu.Unlock()
	if watching {
		a.StopWatch("已停止连续检测读卡模式")
		return
	}
	a.StartWatch()
}

// ActionScanCard connects to the reader, identifies the tag, and probes development card capabilities.
func (a *App) ActionScanCard() {
	a.RunHardwareTask("连接并识卡", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
		progress(-1, "正在激活 13.56MHz 射频场并识别卡片…")
		card, err := r.ScanAndProbe()
		if err != nil {
			a.postUI(func() {
				a.HasCard.Set(false)
				a.CardInField.Set(false)
			})
			return err
		}
		a.applyDetectedCard(card)
		a.appendLog(fmt.Sprintf("识卡成功：UID=%s · %s · %s", card.UID, card.Family, card.Magic.Summary))
		return nil
	})
}

// ActionReadLowFreq queries the PCR532 125kHz coil for EM4100 ID or HID Prox cards.
func (a *App) ActionReadLowFreq(hid bool) {
	label := "读取 125kHz ID 卡"
	if hid {
		label = "读取 125kHz HID 卡"
	}
	a.RunHardwareTask(label, func(r *nfc.Reader, progress func(pct float64, msg string)) error {
		progress(-1, "正在请求 PCR532 低频 125kHz 感应区…")
		tag, err := r.ReadPCR532LowFreq(hid)
		if err != nil {
			return err
		}
		summary := fmt.Sprintf("%s：%s", tag.Protocol, tag.RawHex)
		a.postUI(func() {
			a.LowFreqInfo.Set(summary)
		})
		a.appendLog("低频读卡成功：" + summary)
		return nil
	})
}

// ActionWriteBlock0 preflights the Block 0 (or 7-byte Magic NTAG UID) configuration and opens the safety modal.
func (a *App) ActionWriteBlock0() {
	modeIdx := a.S0ModeIndex.Peek()
	if modeIdx < 0 || modeIdx >= len(s0Modes) {
		modeIdx = 0
	}
	chosen := s0Modes[modeIdx]

	// Magic NTAG 7-byte UID path
	if chosen.Mode == nfc.MagicNTAG {
		uid7, err := nfc.ParseHexBytes(a.S0UIDInput.Peek(), 7)
		if err != nil {
			a.toast("Magic NTAG 模式请输入 7 字节 UID（14 位 HEX，例如 04A1B2C3D4E5F6）")
			return
		}
		newUIDHex := nfc.FormatHexUpper(uid7)
		curUID := ""
		if a.HasCard.Peek() {
			curUID = a.CurrentCard.Peek().UID
		}
		bcc0 := byte(0x88) ^ uid7[0] ^ uid7[1] ^ uid7[2]
		bcc1 := uid7[3] ^ uid7[4] ^ uid7[5] ^ uid7[6]
		a.AskConfirm(ConfirmSpec{
			Title:    "确认改写 Magic NTAG 7 字节 UID",
			Subtitle: "将重写 NTAG 页 0~2 的 UID 与 BCC0/BCC1，并保持静态锁定位清零 (00 00)",
			Items: [][2]string{
				{"目标端口", a.PortDisplayName(a.SelectedPort.Peek())},
				{"当前卡片 UID", fallbackStr(curUID, "写入前自动识别")},
				{"新 7 字节 UID", newUIDHex},
				{"自动计算校验", fmt.Sprintf("BCC0 = 0x%02X · BCC1 = 0x%02X", bcc0, bcc1)},
			},
			ActionLabel: "确认写入 NTAG UID",
			Destructive: true,
			OnConfirm: func() {
				a.RunHardwareTask("写入 Magic NTAG UID", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
					progress(-1, "正在写入 Magic NTAG 页 0~2 并校验…")
					newCard, werr := r.WriteMagicNTAGUID(curUID, newUIDHex)
					if werr != nil {
						return werr
					}
					a.postUI(func() {
						a.CurrentCard.Set(newCard)
						a.HasCard.Set(true)
					})
					a.appendLog("Magic NTAG UID 改写并校验成功，当前新 UID: " + newCard.UID)
					return nil
				})
			},
		})
		return
	}

	raw0, err := nfc.ParseHexBytes(a.S0RawBlock0.Peek(), 16)
	if err != nil {
		a.toast("0 块数据格式错误: " + err.Error())
		return
	}
	info0, err := nfc.InspectBlock0(raw0)
	if err != nil {
		a.toast(err.Error())
		return
	}
	if !info0.BCCValid {
		a.toast(fmt.Sprintf("已拦截：0 块 BCC 校验错误 (当前 0x%02X，应为 0x%02X)，请先点击「自动修正 BCC」", info0.BCC, info0.ExpectedBCC))
		return
	}
	if info0.CascadeTagWarning {
		a.toast("已拦截：4 字节 UID 首字节不能为 0x88 (级联标志 CT)")
		return
	}

	curUID := ""
	if a.HasCard.Peek() && chosen.Mode != nfc.MagicGen1aRescue {
		curUID = a.CurrentCard.Peek().UID
	}
	lockAfter := a.S0LockUFUID.Peek() && (chosen.Mode == nfc.MagicUFUID || chosen.Mode == nfc.MagicGen1a)

	warn := "写入后程序将自动重置射频场并以新 UID 重新选卡、回读校验。"
	if chosen.Mode == nfc.MagicFUID {
		warn = "注意：FUID 卡首次成功写入 0 块后将自动永久固化，此后无法再次更改 UID！"
	} else if lockAfter {
		warn = "高危注意：已勾选「写后立即锁定 UFUID」，封卡不可逆，锁定后将永远无法再次修改 0 块！"
	}

	a.AskConfirm(ConfirmSpec{
		Title:    "确认写入 0 扇区 0 块 (修改 UID)",
		Subtitle: chosen.Label + " · " + chosen.Desc,
		Items: [][2]string{
			{"目标端口", a.PortDisplayName(a.SelectedPort.Peek())},
			{"原卡片 UID", fallbackStr(curUID, "救砖/现场自动识别")},
			{"目标新 UID", info0.UIDHex},
			{"BCC / SAK / ATQA", fmt.Sprintf("0x%02X (校验通过) · SAK %02X · ATQA %s", info0.BCC, info0.SAK, info0.ATQAHex)},
			{"完整 16 字节 0 块", info0.RawHex},
		},
		Warning:     warn,
		ActionLabel: "确认写入 0 块",
		Destructive: lockAfter || chosen.Mode == nfc.MagicFUID,
		OnConfirm: func() {
			keys := a.ActiveKeys()
			a.RunHardwareTask("写入 0 扇区 0 块", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
				progress(0.3, "正在执行 0 块改写与新 UID 射频重选校验…")
				res, werr := r.WriteBlock0(nfc.WriteBlock0Options{
					Mode:           chosen.Mode,
					ExpectedUID:    curUID,
					Block0:         raw0,
					Keys:           keys,
					LockUFUIDAfter: lockAfter,
				})
				if werr != nil {
					return werr
				}
				if card := r.CurrentCard(); card != nil {
					a.postUI(func() {
						a.CurrentCard.Set(*card)
						a.HasCard.Set(true)
					})
				}
				a.appendLog(res.Summary)
				return nil
			})
		},
	})
}

// ActionWriteFullSector0 validates and writes Blocks 0..3 of Sector 0 in anti-lockout order.
func (a *App) ActionWriteFullSector0() {
	modeIdx := a.S0ModeIndex.Peek()
	if modeIdx < 0 || modeIdx >= len(s0Modes) || s0Modes[modeIdx].Mode == nfc.MagicNTAG {
		modeIdx = 0
	}
	chosen := s0Modes[modeIdx]

	b0, err := nfc.ParseHexBytes(a.S0RawBlock0.Peek(), 16)
	if err != nil {
		a.toast("块 0 格式错误: " + err.Error())
		return
	}
	info0, err := nfc.InspectBlock0(b0)
	if err != nil || !info0.BCCValid || info0.CascadeTagWarning {
		a.toast("块 0 BCC 或首字节校验未通过，请先修正块 0")
		return
	}

	write12 := a.S0WriteBlock12.Peek()
	writeTr := a.S0WriteTrailer.Peek()
	if !write12 && !writeTr {
		a.ActionWriteBlock0()
		return
	}

	var blocks [4][]byte
	blocks[0] = b0
	if write12 {
		b1, err1 := nfc.ParseHexBytes(a.S0Block1Hex.Peek(), 16)
		b2, err2 := nfc.ParseHexBytes(a.S0Block2Hex.Peek(), 16)
		if err1 != nil || err2 != nil {
			a.toast("扇区 0 的块 1 和块 2 必须均为 32 位有效 HEX")
			return
		}
		blocks[1], blocks[2] = b1, b2
	}
	if writeTr {
		b3, err3 := nfc.ParseHexBytes(a.S0Block3Hex.Peek(), 16)
		if err3 != nil {
			a.toast("扇区 0 尾块 (块 3) 必须为 32 位有效 HEX")
			return
		}
		if _, aerr := nfc.DecodeAccessBits(b3); aerr != nil {
			a.toast("安全拦截：" + aerr.Error())
			return
		}
		blocks[3] = b3
	}

	curUID := ""
	if a.HasCard.Peek() && chosen.Mode != nfc.MagicGen1aRescue {
		curUID = a.CurrentCard.Peek().UID
	}

	scope := "块 0"
	if write12 {
		scope += " + 块 1, 2"
	}
	if writeTr {
		scope += " + 尾块 3 (密钥/控制位)"
	}

	a.AskConfirm(ConfirmSpec{
		Title:    "确认按安全顺序写入完整 0 扇区",
		Subtitle: "写入顺序：先写数据块 1/2 → 再改写块 0 并重选新 UID → 最后写尾块 3",
		Items: [][2]string{
			{"写入范围", scope},
			{"写入协议", chosen.Label},
			{"目标新 UID", info0.UIDHex},
			{"块 0 数据", info0.RawHex},
		},
		Warning:     "所有访问控制位与 BCC 已通过预检。",
		ActionLabel: "确认写入 0 扇区",
		Destructive: false,
		OnConfirm: func() {
			keys := a.ActiveKeys()
			a.RunHardwareTask("写入完整 0 扇区", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
				progress(0.4, "正在按防锁死顺序写入 0 扇区…")
				res, werr := r.WriteSector0(nfc.WriteSector0Options{
					Mode:         chosen.Mode,
					ExpectedUID:  curUID,
					Blocks:       blocks,
					WriteBlock12: write12,
					WriteTrailer: writeTr,
					Keys:         keys,
				})
				if werr != nil {
					return werr
				}
				if card := r.CurrentCard(); card != nil {
					a.postUI(func() {
						a.CurrentCard.Set(*card)
						a.HasCard.Set(true)
					})
				}
				a.appendLog(res.Summary)
				return nil
			})
		},
	})
}

// ActionLockUFUID prompts an explicit irreversible warning and seals a UFUID card permanently.
func (a *App) ActionLockUFUID() {
	curUID := ""
	if a.HasCard.Peek() {
		curUID = a.CurrentCard.Peek().UID
	}
	a.AskConfirm(ConfirmSpec{
		Title:    "永久锁定 UFUID 卡片（不可逆封卡）",
		Subtitle: "将发送 UFUID 固化指令 (0xE100 + 8500...08)，永久关闭 0x40/0x43 直通指令并冻结 0 块",
		Items: [][2]string{
			{"目标端口", a.PortDisplayName(a.SelectedPort.Peek())},
			{"目标卡 UID", fallbackStr(curUID, "现场识卡确认")},
		},
		Warning:     "警告：封卡操作一旦执行无法撤销！请务必确认整卡 64 块数据及 UID/BCC 已全部写入且校验无误。",
		ActionLabel: "我已知晓风险，永久封卡",
		Destructive: true,
		OnConfirm: func() {
			a.RunHardwareTask("永久锁定 UFUID", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
				progress(-1, "正在执行 UFUID 封卡序列并验证直通指令关闭状态…")
				if err := r.LockUFUID(curUID); err != nil {
					return err
				}
				if card := r.CurrentCard(); card != nil {
					c := *card
					c.Magic.Gen1aDirect = false
					c.Magic.Summary = "UFUID 已永久封卡（不再响应 0x40/0x43 指令）"
					a.postUI(func() {
						a.CurrentCard.Set(c)
						a.HasCard.Set(true)
					})
				}
				a.appendLog("UFUID 永久锁定封卡成功，已确认不再响应 0x40/0x43 直通指令。")
				return nil
			})
		},
	})
}

// ActionReadClassic reads all blocks of a MIFARE Classic card into the editor and auto-archives a snapshot.
func (a *App) ActionReadClassic() {
	reqBlocks := 0
	if v, err := strconv.Atoi(a.CapacityChoice.Peek()); err == nil && v > 0 {
		reqBlocks = v
	}
	keys := a.ActiveKeys()
	useGen1a := a.UseGen1aFallback.Peek()

	a.RunHardwareTask("读取 MIFARE Classic 整卡", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
		doc, err := r.ReadClassic(keys, reqBlocks, useGen1a, progress)
		if err != nil {
			return err
		}
		archPath, _ := nfc.SaveArchiveSnapshot(doc)
		knownBlk := doc.KnownBlockCount()
		knownKeys, totalKeys := doc.VerifiedKeyCount()
		a.postUI(func() {
			a.CurrentCard.Set(doc.Card)
			a.HasCard.Set(true)
			a.LoadDocumentIntoEditor(doc, "实卡读取 "+doc.Card.UID)
			a.RefreshArchives()
		})
		msg := fmt.Sprintf("读卡完成：UID %s · 成功读取 %d/%d 块 · 已验证密钥 %d/%d", doc.Card.UID, knownBlk, len(doc.Blocks), knownKeys, totalKeys)
		if archPath != "" {
			msg += "（已自动归档备份）"
		}
		a.appendLog(msg)
		return nil
	})
}

// ActionWriteClassic preflights and writes selected blocks or the entire card (including optional Sector 0).
func (a *App) ActionWriteClassic(selectedOnly bool, forceFullCloneWithS0 bool) {
	doc := a.Doc.Peek()
	if doc == nil {
		a.toast("当前没有可写入的转储数据")
		return
	}
	includeB0 := a.WriteAllowBlock0.Peek() || forceFullCloneWithS0
	writeTrailers := a.WriteAllowTrail.Peek() || forceFullCloneWithS0

	var indices []int
	if selectedOnly && !forceFullCloneWithS0 {
		for i := range len(doc.Blocks) {
			if a.SelectedBlocks.PeekHas(i) {
				indices = append(indices, i)
			}
		}
		if len(indices) == 0 {
			a.toast("请先在左侧块列表中勾选要写入的数据块")
			return
		}
		if slices.Contains(indices, 0) {
			includeB0 = true
		}
		for _, b := range indices {
			if nfc.IsTrailerBlock(b) {
				writeTrailers = true
			}
		}
	} else {
		for i, hexBlk := range doc.Blocks {
			if hexBlk == "" {
				continue
			}
			if i == 0 && !includeB0 {
				continue
			}
			if nfc.IsTrailerBlock(i) && !writeTrailers {
				continue
			}
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		a.toast("没有符合当前选项的可写数据块")
		return
	}

	// Preflight BCC & Trailer Access Bits right now so any error is shown immediately!
	for _, b := range indices {
		raw, err := nfc.ParseHexBytes(doc.Blocks[b], 16)
		if err != nil {
			a.toast(fmt.Sprintf("块 %d 数据无效: %v", b, err))
			return
		}
		if b == 0 {
			b0, berr := nfc.InspectBlock0(raw)
			if berr != nil || !b0.BCCValid || b0.CascadeTagWarning {
				a.toast("已拦截：块 0 的 BCC 或首字节 0x88 校验未通过，请先在 0 扇区页面修正块 0")
				return
			}
		}
		if nfc.IsTrailerBlock(b) {
			if _, aerr := nfc.DecodeAccessBits(raw); aerr != nil {
				a.toast(fmt.Sprintf("已拦截：块 %d %v", b, aerr))
				return
			}
		}
	}

	modeIdx := a.S0ModeIndex.Peek()
	b0Mode := nfc.MagicAuto
	if modeIdx >= 0 && modeIdx < len(s0Modes) && s0Modes[modeIdx].Mode != nfc.MagicNTAG && s0Modes[modeIdx].Mode != nfc.MagicGen1aRescue {
		b0Mode = s0Modes[modeIdx].Mode
	}

	targetUID := ""
	if a.HasCard.Peek() {
		targetUID = a.CurrentCard.Peek().UID
	}

	title := "确认写入 MIFARE Classic 数据块"
	if forceFullCloneWithS0 {
		title = "确认一键整卡克隆（含 0 扇区 UID 与全部扇区）"
	}
	a.AskConfirm(ConfirmSpec{
		Title:    title,
		Subtitle: "写入顺序已优化：先写扇区 1..N → 再写扇区 0 数据块 → 改写块 0 并重选新 UID → 最后写扇区 0 尾块",
		Items: [][2]string{
			{"目标端口", a.PortDisplayName(a.SelectedPort.Peek())},
			{"目标卡当前 UID", fallbackStr(targetUID, "现场识卡确认")},
			{"计划写入块数", fmt.Sprintf("共 %d 块", len(indices))},
			{"包含 0 块 (UID)", boolYesNo(includeB0) + fmt.Sprintf(" (模式: %s)", b0Mode)},
			{"包含扇区尾块", boolYesNo(writeTrailers)},
		},
		Warning:     "请将目标测试卡平稳放置在感应区，写卡与逐块回读期间请勿移开卡片。",
		ActionLabel: "开始写入并逐块校验",
		Destructive: false,
		OnConfirm: func() {
			docSnap := doc.Clone()
			keys := a.ActiveKeys()
			a.RunHardwareTask("写入 MIFARE Classic 卡片", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
				curUID := targetUID
				if curUID == "" {
					c, serr := r.SelectCard("")
					if serr != nil {
						return serr
					}
					curUID = c.UID
				}
				res, werr := r.WriteClassic(nfc.WriteClassicOptions{
					Doc:           docSnap,
					BlockIndices:  indices,
					ExpectedUID:   curUID,
					Keys:          keys,
					IncludeBlock0: includeB0,
					Block0Mode:    b0Mode,
					WriteTrailers: writeTrailers,
				}, progress)
				if werr != nil {
					return werr
				}
				if card := r.CurrentCard(); card != nil {
					a.postUI(func() {
						a.CurrentCard.Set(*card)
						a.HasCard.Set(true)
					})
				}
				a.appendLog(res.Summary)
				return nil
			})
		},
	})
}

// ActionFormatClassic resets user data blocks to 00..00 and sector trailers to factory FFFFFFFFFFFF / FF078069.
func (a *App) ActionFormatClassic() {
	curUID := ""
	if a.HasCard.Peek() {
		curUID = a.CurrentCard.Peek().UID
	}
	a.AskConfirm(ConfirmSpec{
		Title:    "确认格式化 MIFARE Classic 卡片",
		Subtitle: "将清空全部用户数据块为 00，并将所有扇区密钥恢复为出厂 FFFFFFFFFFFF（保留块 0 UID 不变）",
		Items: [][2]string{
			{"目标端口", a.PortDisplayName(a.SelectedPort.Peek())},
			{"目标卡 UID", fallbackStr(curUID, "现场识卡确认")},
		},
		Warning:     "格式化将清除卡内所有扇区业务数据，操作前建议先读取备份。",
		ActionLabel: "确认格式化为出厂状态",
		Destructive: true,
		OnConfirm: func() {
			keys := a.ActiveKeys()
			a.RunHardwareTask("格式化卡片", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
				uid := curUID
				if uid == "" {
					c, serr := r.SelectCard("")
					if serr != nil {
						return serr
					}
					uid = c.UID
				}
				doneSec, ferr := r.FormatClassic(uid, keys, progress)
				if ferr != nil {
					return ferr
				}
				a.appendLog(fmt.Sprintf("卡片 %s 格式化完成：共重置 %d 个扇区为出厂默认配置", uid, doneSec))
				return nil
			})
		},
	})
}

// ActionCheckSectorKeys tests the active key book across every sector of the placed card.
func (a *App) ActionCheckSectorKeys() {
	keys := a.ActiveKeys()
	a.RunHardwareTask("检测各扇区密钥匹配状态", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
		doc, err := r.ReadClassic(keys, 0, false, progress)
		if err != nil {
			return err
		}
		secs, _ := nfc.NumSectors(len(doc.Blocks))
		rows := make([]string, 0, secs)
		for s := range secs {
			sk := doc.GetSectorKeys(s)
			ka := fallbackStr(sk.KeyA, "------------ (未知)")
			kb := fallbackStr(sk.KeyB, "------------ (未知)")
			rows = append(rows, fmt.Sprintf("扇区 %02d  │  Key A: %-20s  │  Key B: %s", s, ka, kb))
		}
		knownK, totalK := doc.VerifiedKeyCount()
		a.postUI(func() {
			a.SectorKeyCheck.Set(rows)
			a.CurrentCard.Set(doc.Card)
			a.HasCard.Set(true)
		})
		a.appendLog(fmt.Sprintf("密钥检测完成：UID %s · 共匹配 %d/%d 个扇区密钥", doc.Card.UID, knownK, totalK))
		return nil
	})
}

// ActionImportDump opens a native file picker to load a dump into the editor.
func (a *App) ActionImportDump() {
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:  a.Win,
			Title:   "导入卡片转储文件",
			Filters: dumpFileFilters,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		a.LoadFileFromPath(paths[0])
	}()
}

// LoadFileFromPath loads either a key dictionary (.dic) or a card dump (.json/.mfd/.bin/.dump/.mct/.eml).
func (a *App) LoadFileFromPath(path string) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".dic" {
		keys, err := nfc.LoadKeyDictionaryFile(path)
		if err != nil {
			a.appendLog("导入密钥字典失败: " + err.Error())
			return
		}
		merged := nfc.MergeKeyLists(keys, a.ActiveKeys())
		a.postUI(func() {
			a.KeyBookText.Set(strings.Join(merged, "\n"))
			a.Page.Set(PageKeys)
		})
		_ = nfc.SaveUserKeys(merged)
		a.appendLog(fmt.Sprintf("成功导入密钥文件 %s（新增合并后共 %d 个唯一密钥）", filepath.Base(path), len(merged)))
		return
	}

	doc, err := nfc.LoadDocumentFile(path)
	if err != nil {
		a.appendLog("导入转储失败: " + err.Error())
		return
	}
	a.postUI(func() {
		a.LoadDocumentIntoEditor(doc, filepath.Base(path))
	})
	a.appendLog(fmt.Sprintf("已加载转储文件：%s (%d 块，UID %s)", filepath.Base(path), len(doc.Blocks), fallbackStr(doc.Card.UID, "未标注")))
}

// ActionExportDump opens a native Save sheet and exports the current document in the chosen extension.
func (a *App) ActionExportDump(defaultExt string) {
	doc := a.Doc.Peek()
	if doc == nil {
		return
	}
	if defaultExt == "" {
		defaultExt = ".json"
	}
	uid := fallbackStr(doc.Card.UID, "card_dump")
	defaultName := uid + defaultExt
	docSnap := doc.Clone()

	go func() {
		savePath, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:      a.Win,
			Title:       "导出卡片转储",
			DefaultPath: defaultName,
			Filters:     dumpFileFilters,
		})
		if err != nil || savePath == "" {
			return
		}
		ext := filepath.Ext(savePath)
		if ext == "" {
			ext = defaultExt
			savePath += ext
		}
		data, err := docSnap.ExportBytes(ext)
		if err != nil {
			a.appendLog("导出失败: " + err.Error())
			return
		}
		if err := nfc.SaveAtomic(savePath, data); err != nil {
			a.appendLog("写入文件失败: " + err.Error())
			return
		}
		a.appendLog("已导出转储至: " + savePath)
	}()
}

// ActionImportKeyFile loads an external .dic/.txt dictionary file into the Key Book.
func (a *App) ActionImportKeyFile() {
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent: a.Win,
			Title:  "导入密钥字典 (.dic / .txt)",
			Filters: []mygo.FileFilter{
				{Name: "密钥字典", Extensions: []string{"dic", "txt", "keys"}},
			},
		})
		if err != nil || len(paths) == 0 {
			return
		}
		keys, err := nfc.LoadKeyDictionaryFile(paths[0])
		if err != nil {
			a.appendLog("读取密钥字典失败: " + err.Error())
			return
		}
		merged := nfc.MergeKeyLists(keys, a.ActiveKeys())
		a.postUI(func() {
			a.KeyBookText.Set(strings.Join(merged, "\n"))
		})
		_ = nfc.SaveUserKeys(merged)
		a.appendLog(fmt.Sprintf("已导入 %s，当前密钥本共 %d 个唯一密钥", filepath.Base(paths[0]), len(merged)))
	}()
}

// ActionLoadCompareFile picks a dump file for slot A or slot B in the comparator.
func (a *App) ActionLoadCompareFile(slotB bool) {
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:  a.Win,
			Title:   "选择用于对比的卡片转储",
			Filters: dumpFileFilters,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		doc, err := nfc.LoadDocumentFile(paths[0])
		if err != nil {
			a.appendLog("读取对比转储失败: " + err.Error())
			return
		}
		name := filepath.Base(paths[0])
		a.postUI(func() {
			if slotB {
				a.CompareDocB.Set(doc)
				a.CompareNameB.Set(name)
			} else {
				a.CompareDocA.Set(doc)
				a.CompareNameA.Set(name)
			}
			a.RecomputeDiff()
		})
	}()
}

// ActionMergeCompareDumps merges partial dumps A and B into the active editor when no blocks conflict.
func (a *App) ActionMergeCompareDumps() {
	merged, err := nfc.MergeDocuments(a.CompareDocA.Peek(), a.CompareDocB.Peek())
	if err != nil {
		a.appendLog("合并转储失败: " + err.Error())
		return
	}
	a.LoadDocumentIntoEditor(merged, "合并结果")
	a.Page.Set(PageClassic)
	a.appendLog(fmt.Sprintf("成功合并两份转储，已知块数 %d/%d，已载入整卡编辑器", merged.KnownBlockCount(), len(merged.Blocks)))
}

// ActionReadNTAG reads pages from an NTAG21x / Ultralight tag and decodes NDEF records automatically.
func (a *App) ActionReadNTAG() {
	pwd := a.NTAGPassword.Peek()
	a.RunHardwareTask("读取 NTAG / Ultralight 标签", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
		dump, err := r.ReadNTAG(0, pwd, progress)
		if err != nil {
			return err
		}
		recs, _ := nfc.ParseNDEFFromType2(dump.UserBytes())
		a.postUI(func() {
			a.CurrentCard.Set(dump.Card)
			a.HasCard.Set(true)
			a.NTAGDump.Set(dump)
			a.NTAGRecords.Set(recs)
		})
		a.appendLog(fmt.Sprintf("读取 NTAG 完成：UID %s · %s · 共 %d 页，解析到 %d 条 NDEF 记录",
			dump.Card.UID, fallbackStr(dump.Card.NTAGType, "Type 2"), dump.TotalPages, len(recs)))
		return nil
	})
}

// ActionWriteNDEFToNTAG encodes the active NDEF record into Type 2 TLV and writes it to NTAG pages 4+.
func (a *App) ActionWriteNDEFToNTAG() {
	msg, summary, err := a.BuildActiveNDEF()
	if err != nil {
		a.toast("生成 NDEF 记录失败: " + err.Error())
		return
	}
	tlv, err := nfc.WrapType2TLV(msg)
	if err != nil {
		a.toast(err.Error())
		return
	}
	curUID := ""
	if a.HasCard.Peek() {
		curUID = a.CurrentCard.Peek().UID
	}
	pwd := a.NTAGPassword.Peek()
	pagesNeeded := (len(tlv) + 3) / 4

	a.AskConfirm(ConfirmSpec{
		Title:    "确认向 NTAG 标签写入 NDEF 记录",
		Subtitle: summary,
		Items: [][2]string{
			{"目标标签 UID", fallbackStr(curUID, "现场识卡确认")},
			{"NDEF 负载大小", fmt.Sprintf("%d 字节 (TLV 封装后 %d 字节，占用 %d 页)", len(msg), len(tlv), pagesNeeded)},
			{"写入页范围", fmt.Sprintf("页 4 .. 页 %d", 4+pagesNeeded-1)},
		},
		ActionLabel: "确认写入 NTAG",
		Destructive: false,
		OnConfirm: func() {
			a.RunHardwareTask("写入 NTAG NDEF", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
				uid := curUID
				if uid == "" {
					c, serr := r.SelectCard("")
					if serr != nil {
						return serr
					}
					uid = c.UID
				}
				written, werr := r.WriteNTAG(4, tlv, uid, pwd, progress)
				if werr != nil {
					return werr
				}
				a.appendLog(fmt.Sprintf("NDEF 已写入 NTAG 标签 %s（共写入并校验 %d 页）", uid, written))
				return nil
			})
		},
	})
}

// ActionEmulateNDEFType4 turns the PN532/PCR532 reader into a virtual NFC Forum Type 4 Tag for 25 seconds.
func (a *App) ActionEmulateNDEFType4() {
	msg, summary, err := a.BuildActiveNDEF()
	if err != nil {
		a.toast("生成 NDEF 记录失败: " + err.Error())
		return
	}
	a.RunHardwareTask("Type 4 NDEF 模拟卡", func(r *nfc.Reader, progress func(pct float64, msg string)) error {
		progress(-1, "模拟中 ("+summary+") · 请将手机背面 NFC 区贴近读卡器…")
		if err := r.EmulateType4NDEF(msg, 25*time.Second, a.appendLog); err != nil {
			return err
		}
		a.appendLog("Type 4 NDEF 手机碰一碰模拟已完成。")
		return nil
	})
}

func fallbackStr(val, def string) string {
	if strings.TrimSpace(val) == "" {
		return def
	}
	return val
}

func boolYesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

package app

import (
	"fmt"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nfcgear/internal/nfc"
)

func (a *App) pageOverview() {
	c := ui.Current()
	ui.ScrollView().Style(pageScrollStyle).Children(func() {
		// Smart Card Visual Hero Card
		ui.Column().Style(heroCardStyle).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(12), s.Wrap(true)).Children(func() {
				ui.Image(brandBadgeSVG).Style(s.Width(44), s.Height(44), s.NoShrink(true))
				ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(200)).Children(func() {
					ui.Row().Style(rowWrap).Children(func() {
						ui.Text(func() string {
							if a.HasCard.Get() {
								return string(a.CurrentCard.Get().Family)
							}
							if a.Watching.Get() {
								return "连续寻卡中 · 请放入卡片"
							}
							return "等待识别 IC / NFC 卡片"
						}).Style(s.FontSize(18), s.FontWeight(s.Bold))

						ui.Show(func() bool { return a.Connected.Get() }, func() {
							statusPill(a.FirmwareText, colBCCOkBg, colBCCOkFg)
						}, func() {
							statusPill("读卡器待连接", s.Palette.Surface, s.Palette.TextMuted)
						})

						ui.Show(func() bool { return a.Watching.Get() }, func() {
							ui.Dynamic(func() {
								paused := a.WatchPaused.Get()
								inField := a.CardInField.Get()
								if paused {
									statusPill("连续检测已自动让位", colWarnBg, colWarnFg)
								} else if inField {
									statusPill("连续检测 · 卡片在场", colBCCOkBg, colBCCOkFg)
								} else {
									statusPill("连续检测 · 等待放卡", colUIDBg, colUIDFg)
								}
							})
						})
					})
					ui.Text(func() string {
						if a.HasCard.Get() {
							return a.CurrentCard.Get().Description
						}
						return "将卡片置于 PCR532 / PN532 读卡器 13.56MHz 感应区，可开启「连续检测 (⇧⌘R)」放卡即识，或点击「单次识卡 (⌘R)」。"
					}).Style(mutedTextStyle)
				})

				ui.Row().Style(rowWrap).Children(func() {
					ui.Show(func() bool { return a.Watching.Get() }, func() {
						ui.Button("停止连续检测 (⇧⌘R)").
							Key("hero-stop-watch-btn").
							Style(dangerBtnStyle).
							OnClick(func() { a.ActionToggleWatch() })
					}, func() {
						ui.Button("开启连续检测 (⇧⌘R)").
							Key("hero-watch-btn").
							OnClick(func() { a.ActionToggleWatch() })
					})

					ui.PrimaryButton("单次识卡 (⌘R)").Key("hero-scan-btn").OnClick(func() {
						a.ActionScanCard()
					})
				})
			})

			// Continuous Watch Mode Configuration Bar
			ui.Row().Style(subtleBoxStyle, s.Padding(9, 14), rowWrap).Children(func() {
				ui.Icon(iconRefresh).Style(s.TextColor(s.Palette.Accent))
				ui.Checkbox(a.WatchAutoRead, "放卡自动读取整卡数据 / NDEF 并自动归档").
					Key("hero-watch-autoread").
					Style(s.FontSize(12.5), s.FontWeight(s.Semibold))
				ui.Text(func() string {
					if a.WatchAutoRead.Get() {
						return "（识别新卡后自动读 M1 全扇区并备份，或读 NTAG 全页与 NDEF）"
					}
					return "（默认快速识卡：毫秒级识别 UID / SAK / ATQA 与 0 扇区类型）"
				}).Style(tinyMutedStyle, s.Grow(1))

				ui.Text(func() string {
					if a.Watching.Get() {
						return fmt.Sprintf("本次已识别 %d 张 · 点击写卡自动让位", a.WatchCount.Get())
					}
					return "支持同卡防抖 · 写卡智能让位"
				}).Style(s.Dynamic(func() s.Attr {
					if a.Watching.Get() {
						return s.Of(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(colUIDFg))
					}
					return tinyMutedStyle
				}))
			})

			ui.Show(func() bool { return a.HasCard.Get() }, func() {
				ui.Divider()
				ui.Dynamic(func() {
					card := a.CurrentCard.Get()
					watching := a.Watching.Get()
					inField := a.CardInField.Get()
					ui.Row().Style(s.Gap(12), s.Wrap(true), s.Align(s.Center)).Children(func() {
						ui.Column().Style(subtleBoxStyle, s.Padding(10, 14), s.Gap(2)).Children(func() {
							ui.Row().Style(rowCenter).Children(func() {
								ui.Text("卡片 UID").Style(tinyMutedStyle)
								if watching {
									if inField {
										statusPill("在场", colBCCOkBg, colBCCOkFg)
									} else {
										statusPill("已移开", colWarnBg, colWarnFg)
									}
								}
							})
							ui.Row().Style(rowCenter).Children(func() {
								ui.Text(card.UID).Style(s.Font("monospace"), s.FontSize(18), s.FontWeight(s.Bold), s.TextColor(colUIDFg)).Selectable()
								ui.Button("复制").Style(s.Padding(2, 8), s.FontSize(11.5)).OnClick(func() {
									c.Clipboard().SetText(card.UID)
									c.Toast("已复制 UID: " + card.UID)
								})
							})
						})

						ui.Column().Style(subtleBoxStyle, s.Padding(10, 14), s.Gap(2)).Children(func() {
							ui.Text("协议参数").Style(tinyMutedStyle)
							ui.Text(fmt.Sprintf("ATQA %s  ·  SAK %s", card.ATQA, card.SAK)).Style(monoBoldStyle)
						})

						if card.IsClassic() {
							secs, _ := nfc.NumSectors(card.ClassicBlocks)
							ui.Column().Style(subtleBoxStyle, s.Padding(10, 14), s.Gap(2)).Children(func() {
								ui.Text("扇区架构").Style(tinyMutedStyle)
								ui.Text(fmt.Sprintf("%d 扇区 / %d 块 (%d B)", secs, card.ClassicBlocks, card.ClassicBlocks*16)).Style(monoBoldStyle)
							})
						} else if card.NTAGType != "" {
							ui.Column().Style(subtleBoxStyle, s.Padding(10, 14), s.Gap(2)).Children(func() {
								ui.Text("NTAG 型号").Style(tinyMutedStyle)
								ui.Text(card.NTAGType).Style(monoBoldStyle)
							})
						}
					})

					if card.MagicProbed {
						bg, fg := colUIDBg, colUIDFg
						if card.Magic.Gen1aDirect || card.Magic.NTAGDirect20 {
							bg, fg = colBCCOkBg, colBCCOkFg
						}
						ui.Row().Style(s.Padding(10, 14), s.Radius(10), s.Background(bg), s.TextColor(fg), s.Align(s.Center), s.Gap(10)).Children(func() {
							ui.Icon(iconSector0)
							ui.Text("0 扇区特性检测：" + card.Magic.Summary).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.Grow(1))
							ui.Button("前往 0 扇区改写").Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
								a.Page.Set(PageSector0)
							})
						})
					}
				})
			})
		})

		// Two-column quick operations & preferences
		ui.Box().Style(twoColGrid).Children(func() {
			sectionCard("13.56 MHz 高频 IC / NFC 快捷入口", "常用卡片读写、0 扇区改写与文件导入一触即达", func() {
				ui.Row().Style(rowWrap).Children(func() {
					ui.PrimaryButton("0 扇区 / UID 专写").Key("quick-s0").OnClick(func() {
						if a.HasCard.Peek() {
							uid := a.CurrentCard.Peek().UID
							if len(uid) == 8 {
								a.S0UIDInput.Set(uid)
								a.RecomputeS0FromFields()
							}
						}
						a.Page.Set(PageSector0)
					})
					ui.Button("读取 M1 整卡数据").Key("quick-read-m1").OnClick(func() {
						a.Page.Set(PageClassic)
						a.ActionReadClassic()
					})
					ui.Button("读取 NTAG 标签").OnClick(func() {
						a.Page.Set(PageNTAG)
						a.ActionReadNTAG()
					})
					ui.Button("导入本地转储 (⌘O)").OnClick(func() {
						a.ActionImportDump()
					})
				})
				ui.Text("提示：支持将 .json / .mfd / .bin / .dump / .mct / .eml 或 .dic 密钥字典文件直接拖入窗口任意位置加载。").
					Style(tinyMutedStyle)
			})

			sectionCard("125 kHz 低频扩展 & 界面外观", "支持 PCR532 双频读卡器低频只读识别与主题切换", func() {
				ui.Row().Style(rowWrap).Children(func() {
					ui.Button("读 125kHz ID 卡 (EM4100)").OnClick(func() { a.ActionReadLowFreq(false) })
					ui.Button("读 125kHz HID Prox 卡").OnClick(func() { a.ActionReadLowFreq(true) })
				})
				ui.Show(func() bool { return a.LowFreqInfo.Get() != "" }, func() {
					ui.Row().Style(subtleBoxStyle, s.Padding(8, 12), rowCenter).Children(func() {
						ui.Text(a.LowFreqInfo).Style(monoBoldStyle, s.Grow(1)).Selectable()
						ui.Button("复制").Style(s.Padding(2, 8), s.FontSize(11.5)).OnClick(func() {
							c.Clipboard().SetText(a.LowFreqInfo.Peek())
							c.Toast("已复制低频卡号")
						})
					})
				})
				ui.Divider()
				ui.Row().Style(rowCenter).Children(func() {
					ui.Text("界面主题").Style(mutedTextStyle)
					themeIdx := ui.NewSignal(0)
					ui.Watch(themeIdx.Get, func(idx, _ int) {
						modes := []string{"system", "light", "dark"}
						if idx >= 0 && idx < len(modes) {
							a.ThemeMode.Set(modes[idx])
						}
					})
					ui.Segmented(themeIdx, "跟随系统", "浅色", "深色").Label("界面主题")
				})
			})
		})

		sectionCard("跨平台真机连接与写卡安全指南", "纯 Go 原生串口直连，无需安装 libnfc、Python 或浏览器插件", func() {
			ui.Box().Style(s.Columns(s.Repeat(3, s.Fr(1))), s.Gap(12)).Children(func() {
				guideBox := func(osTitle, portPat, tip string) {
					ui.Column().Style(subtleBoxStyle, s.Gap(4)).Children(func() {
						ui.Text(osTitle).Style(s.FontWeight(s.Bold), s.FontSize(13))
						ui.Text(portPat).Style(monoStyle, s.TextColor(s.Palette.Accent))
						ui.Text(tip).Style(tinyMutedStyle)
					})
				}
				guideBox("macOS", "/dev/cu.usbserial-*", "自动隐藏阻塞型 tty.* 与蓝牙端口；CH340/CP210x 插入即识别，内置 LowVbat 自动唤醒。")
				guideBox("Windows", "COM3 / COM4 ...", "支持 CH340/CH341 与 CP210x 驱动，按端口号自然排序，单文件免运行时即开即用。")
				guideBox("Linux", "/dev/ttyUSB0 / ttyACM0", "自动解析 sysfs USB 芯片型号；若提示权限不足，将用户加入 dialout 组并移除 brltty 即可。")
			})
		})
	})
}

func (a *App) pageSector0() {
	ui.ScrollView().Style(pageScrollStyle).Children(func() {
		// Card 1: Block 0 Visual Anatomy & Live Builder
		sectionCard(
			"16 字节 0 块 (UID / 厂商块) 可视化构造与防变砖校验",
			"实时解析 UID、BCC 异或校验字节、SAK 容量标识与 ATQA，自动拦截会导致 CUID/FUID 锁死的非法 BCC 或 0x88 级联首字节",
			func() {
				// Visual 5-segment breakdown pills
				ui.Dynamic(func() {
					rawHex := nfc.CleanHex(a.S0RawBlock0.Get())
					raw, err := nfc.ParseHexBytes(rawHex, 16)
					if err != nil {
						ui.Row().Style(s.Padding(10, 12), s.Radius(8), s.Background(colDangerBg), s.TextColor(colDangerFg)).Children(func() {
							ui.Text(fmt.Sprintf("当前 0 块 HEX 长度或字符非法（需 32 位十六进制字符，当前 %d 位）：%v", len(rawHex), err)).Style(s.FontSize(12.5))
						})
						return
					}
					info, _ := nfc.InspectBlock0(raw)

					ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
						segBox := func(caption, hexVal string, bg, fg s.Color) {
							ui.Column().Style(s.Padding(8, 12), s.Radius(9), s.Background(bg), s.Gap(2)).Children(func() {
								ui.Text(caption).Style(s.FontSize(11), s.TextColor(fg.Alpha(0.85)))
								ui.Text(hexVal).Style(s.Font("monospace"), s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(fg)).Selectable()
							})
						}
						segBox("UID (字节 0~3)", nfc.FormatHexSpaced(raw[0:4]), colUIDBg, colUIDFg)
						if info.BCCValid {
							segBox("BCC 校验 (字节 4 ✓)", fmt.Sprintf("%02X", info.BCC), colBCCOkBg, colBCCOkFg)
						} else {
							segBox(fmt.Sprintf("BCC 错误 (应为 %02X)", info.ExpectedBCC), fmt.Sprintf("%02X", info.BCC), colDangerBg, colDangerFg)
						}
						segBox("SAK (字节 5)", fmt.Sprintf("%02X", info.SAK), colKeyABg, colKeyAFg)
						segBox("ATQA (字节 6~7)", nfc.FormatHexSpaced(raw[6:8]), colACLBg, colACLFg)
						segBox("厂商数据 (字节 8~15)", nfc.FormatHexSpaced(raw[8:16]), colSubtleBg, s.Palette.Text)
					})

					if !info.BCCValid || info.CascadeTagWarning {
						ui.Row().Style(s.Padding(10, 14), s.Radius(9), s.Background(colWarnBg), s.TextColor(colWarnFg), rowCenter).Children(func() {
							msg := ""
							if !info.BCCValid {
								msg = fmt.Sprintf("检测到 BCC 校验值不匹配：当前 0x%02X，根据前 4 字节异或计算应为 0x%02X。", info.BCC, info.ExpectedBCC)
							}
							if info.CascadeTagWarning {
								msg += " 警告：首字节为 0x88 (级联标志 CT)，会导致 4 字节卡防冲突失败！"
							}
							ui.Text(msg).Style(s.FontSize(12.5), s.Grow(1))
							if !info.BCCValid {
								ui.PrimaryButton("一键自动修正 BCC").Key("btn-fix-bcc").OnClick(func() {
									if fixed, ferr := nfc.FixBlock0BCC(raw); ferr == nil {
										a.S0RawBlock0.Set(nfc.FormatHexUpper(fixed))
										a.SyncS0FieldsFromRaw(a.S0RawBlock0.Peek())
									}
								})
							}
						})
					}
				})

				// Structured editor inputs
				ui.Row().Style(rowWrap, s.Gap(10)).Children(func() {
					ui.Column().Style(s.Gap(4)).Children(func() {
						ui.Text("目标 UID (M1 8位 / NTAG 14位 HEX)").Style(tinyMutedStyle)
						ui.TextInput(a.S0UIDInput).
							Key("s0-uid-input").
							Placeholder("例如 3A7F21C4").
							Style(monoStyle, s.Width(168)).
							OnChange(func() { a.RecomputeS0FromFields() })
					})
					ui.Column().Style(s.Gap(4)).Children(func() {
						ui.Text("SAK (1B)").Style(tinyMutedStyle)
						ui.TextInput(a.S0SAKInput).
							Placeholder("08").
							Style(monoStyle, s.Width(64)).
							OnChange(func() { a.RecomputeS0FromFields() })
					})
					ui.Column().Style(s.Gap(4)).Children(func() {
						ui.Text("ATQA (2B)").Style(tinyMutedStyle)
						ui.TextInput(a.S0ATQAInput).
							Placeholder("0400").
							Style(monoStyle, s.Width(82)).
							OnChange(func() { a.RecomputeS0FromFields() })
					})
					ui.Column().Style(s.Gap(4), s.Grow(1), s.MinWidth(200)).Children(func() {
						ui.Text("厂商标识字节 (8 字节 / 16 位 HEX)").Style(tinyMutedStyle)
						ui.TextInput(a.S0MfgInput).
							Placeholder("6263646566676869").
							Style(monoStyle).
							OnChange(func() { a.RecomputeS0FromFields() })
					})
				})

				// Quick helper buttons & presets
				ui.Row().Style(rowWrap).Children(func() {
					ui.Button("随机生成合法 4B UID").Key("btn-rand-uid4").OnClick(func() {
						a.S0UIDInput.Set(nfc.RandomValidUID4())
						a.RecomputeS0FromFields()
					})
					ui.Button("随机 7B NTAG UID").OnClick(func() {
						a.S0UIDInput.Set(nfc.RandomValidUID7())
						a.S0ModeIndex.Set(7)
					})
					ui.Button("预设: M1 1K (08/0400)").OnClick(func() {
						a.S0SAKInput.Set("08")
						a.S0ATQAInput.Set("0400")
						a.RecomputeS0FromFields()
					})
					ui.Button("预设: M1 4K (18/0200)").OnClick(func() {
						a.S0SAKInput.Set("18")
						a.S0ATQAInput.Set("0200")
						a.RecomputeS0FromFields()
					})
					ui.Show(func() bool { return a.HasCard.Get() }, func() {
						ui.Button("载入当前识卡 UID").OnClick(func() {
							uid := a.CurrentCard.Peek().UID
							a.S0UIDInput.Set(uid)
							if len(uid) == 14 {
								a.S0ModeIndex.Set(7)
							} else {
								a.RecomputeS0FromFields()
							}
						})
					})
					ui.Button("同步到编辑器块 0").OnClick(func() {
						raw, err := nfc.ParseHexBytes(a.S0RawBlock0.Peek(), 16)
						if err != nil {
							a.toast("块 0 HEX 无效: " + err.Error())
							return
						}
						doc := a.Doc.Peek()
						if doc != nil && len(doc.Blocks) > 0 {
							doc.Blocks[0] = nfc.FormatHexUpper(raw)
							a.DocRevision.Update(func(n int) int { return n + 1 })
							a.toast("已将构造的 0 块同步至整卡编辑器")
						}
					})
				})

				ui.Column().Style(s.Gap(4)).Children(func() {
					ui.Text("完整 0 块原始 HEX (32 位，可直接粘贴转储首行，自动双向联动)").Style(tinyMutedStyle)
					ui.TextInput(a.S0RawBlock0).
						Key("s0-raw-block0").
						Placeholder("32 位十六进制 0 块数据").
						Style(monoBoldStyle).
						OnChange(func() { a.SyncS0FieldsFromRaw(a.S0RawBlock0.Peek()) })
				})
			},
		)

		// Card 2: Card Type / Protocol Picker
		sectionCard(
			"目标魔术卡 / 开发卡类型与协议选择",
			"支持市面主流全部可改写 0 扇区卡型；不确定卡型时保持「智能自动」即可安全探测并选择最佳协议",
			func() {
				ui.Box().Style(s.Columns(s.Repeat(4, s.Fr(1))), s.Gap(8)).Children(func() {
					for idx, item := range s0Modes {
						i := idx
						m := item
						ui.Column().
							Key("s0-mode-"+string(m.Mode)).
							Role(ui.RoleRadio).
							Focusable().
							Label(m.Label).
							Checked(func() bool { return a.S0ModeIndex.Get() == i }).
							OnClick(func() { a.S0ModeIndex.Set(i) }).
							Style(s.Dynamic(func() s.Attr {
								active := a.S0ModeIndex.Get() == i
								base := s.Of(
									s.Padding(10, 12),
									s.Gap(4),
									s.Radius(10),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Background(colSubtleBg),
									s.Cursor(s.CursorPointer),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
								)
								if active {
									return s.Of(
										base,
										s.BorderWidth(2),
										s.BorderColor(s.Palette.Accent),
										s.Background(s.Palette.Accent.Alpha(0.10)),
									)
								}
								return base
							})).
							Children(func() {
								ui.Text(m.Label).Style(s.FontSize(13), s.FontWeight(s.Bold))
								ui.Text(m.Desc).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.MaxLines(2))
							})
					}
				})
			},
		)

		// Card 3: Full Sector 0 / Clone / UFUID Seal Actions
		sectionCard(
			"执行写入、整卡克隆与 UFUID 封卡操作",
			"所有写卡动作均先经过防变砖预检与二次确认弹窗，写后自动重置射频场并逐字节回读核验",
			func() {
				ui.Row().Style(rowWrap, s.Gap(16)).Children(func() {
					ui.Checkbox(a.S0WriteBlock12, "同时写入扇区 0 数据块 (块 1 & 块 2)")
					ui.Checkbox(a.S0WriteTrailer, "同时写入扇区 0 尾块 (块 3 密钥/控制位)")
					ui.Checkbox(a.S0LockUFUID, "UFUID 写完校验成功后立即永久锁定封卡")
				})

				ui.Show(func() bool { return a.S0WriteBlock12.Get() || a.S0WriteTrailer.Get() }, func() {
					ui.Column().Style(subtleBoxStyle, s.Gap(8)).Children(func() {
						ui.Show(func() bool { return a.S0WriteBlock12.Get() }, func() {
							ui.Row().Style(rowCenter).Children(func() {
								ui.Text("块 1 (16B)").Style(s.Width(76), tinyMutedStyle)
								ui.TextInput(a.S0Block1Hex).Style(monoStyle, s.Grow(1))
							})
							ui.Row().Style(rowCenter).Children(func() {
								ui.Text("块 2 (16B)").Style(s.Width(76), tinyMutedStyle)
								ui.TextInput(a.S0Block2Hex).Style(monoStyle, s.Grow(1))
							})
						})
						ui.Show(func() bool { return a.S0WriteTrailer.Get() }, func() {
							ui.Row().Style(rowCenter).Children(func() {
								ui.Text("尾块 3 (16B)").Style(s.Width(76), tinyMutedStyle)
								ui.TextInput(a.S0Block3Hex).Style(monoStyle, s.Grow(1))
								ui.Button("恢复出厂尾块").Style(s.FontSize(11.5)).OnClick(func() {
									a.S0Block3Hex.Set("FFFFFFFFFFFFFF078069FFFFFFFFFFFF")
								})
							})
							ui.Text(func() string {
								raw, err := nfc.ParseHexBytes(a.S0Block3Hex.Get(), 16)
								if err != nil {
									return "尾块格式错误: " + err.Error()
								}
								ac, aerr := nfc.DecodeAccessBits(raw)
								if aerr != nil {
									return "⚠ " + aerr.Error()
								}
								return "✓ 尾块控制位校验合法 · " + ac.Descriptions[3]
							}).Style(tinyMutedStyle)
						})
					})
				})

				ui.Row().Style(rowWrap, s.Gap(10)).Children(func() {
					ui.PrimaryButton("写入 0 块 (修改 UID)").
						Key("btn-write-block0").
						OnClick(func() { a.ActionWriteBlock0() })

					ui.Button("写入完整 0 扇区").
						Key("btn-write-sector0").
						OnClick(func() { a.ActionWriteFullSector0() })

					ui.Button("一键整卡克隆 (编辑器全盘 + 0 扇区)").
						Key("btn-clone-all").
						Tooltip("将「整卡读写与编辑」中的全部扇区及块 0 按安全防锁顺序完整克隆到目标卡").
						OnClick(func() { a.ActionWriteClassic(false, true) })

					ui.Spacer()

					ui.Button("永久锁定 UFUID 封卡").
						Key("btn-lock-ufuid").
						Style(dangerBtnStyle).
						OnClick(func() { a.ActionLockUFUID() })
				})
			},
		)
	})
}

func (a *App) pageClassic() {
	ui.Column().Style(s.Grow(1), s.MinHeight(0), s.Padding(14, 20, 16), s.Gap(12)).Children(func() {
		// Top Action Toolbar
		ui.Row().Style(cardStyle, s.Padding(10, 14), rowWrap).Children(func() {
			ui.SelectNamed(a.CapacityChoice, []string{"auto", "64", "256", "128", "20"}, func(v string) string {
				switch v {
				case "20":
					return "容量: Mini (20 块)"
				case "64":
					return "容量: 1K (64 块)"
				case "128":
					return "容量: 2K (128 块)"
				case "256":
					return "容量: 4K (256 块)"
				default:
					return "容量: 自动匹配"
				}
			}).Label("卡片容量").Style(s.Width(148))

			ui.PrimaryButton("读取整卡").Key("btn-read-classic").OnClick(func() { a.ActionReadClassic() })
			ui.Button("导入转储").Key("btn-import-dump").OnClick(func() { a.ActionImportDump() })
			ui.Button("导出 JSON").OnClick(func() { a.ActionExportDump(".json") })
			ui.Button("导出 MFD/BIN").OnClick(func() { a.ActionExportDump(".mfd") })

			ui.Button("新建空白").OnClick(func() {
				blks := 64
				if n, err := strconv.Atoi(a.CapacityChoice.Peek()); err == nil && n > 0 {
					blks = n
				}
				if doc, err := nfc.NewBlankFactoryDocument(blks, nfc.RandomValidUID4()); err == nil {
					a.LoadDocumentIntoEditor(doc, "新建空白模板")
					a.toast(fmt.Sprintf("已生成 %d 块出厂空白模板", blks))
				}
			})

			ui.Spacer()
			ui.Button("格式化卡片").Style(dangerBtnStyle).OnClick(func() { a.ActionFormatClassic() })
		})

		// Split Center Table + Right Inspector
		ui.Row().Style(s.Grow(1), s.MinHeight(0), s.Gap(14), s.Align(s.Stretch)).Children(func() {
			// Left: Visual Sector & Block Browser
			ui.Column().Style(cardStyle, s.Grow(1), s.MinWidth(0), s.Height(s.Fill), s.Padding(12, 14), s.Gap(8)).Children(func() {
				ui.Row().Style(rowWrap).Children(func() {
					ui.Text(func() string {
						a.DocRevision.Get()
						doc := a.Doc.Get()
						if doc == nil {
							return "转储数据表"
						}
						knownK, totalK := doc.VerifiedKeyCount()
						uid := fallbackStr(doc.Card.UID, "未绑定")
						return fmt.Sprintf("UID %s · 已知块 %d/%d · 密钥 %d/%d", uid, doc.KnownBlockCount(), len(doc.Blocks), knownK, totalK)
					}).Style(s.FontSize(13), s.FontWeight(s.Bold), s.Grow(1))

					ui.Button("勾选数据块").Style(s.Padding(3, 9), s.FontSize(11.5)).OnClick(func() {
						doc := a.Doc.Peek()
						if doc == nil {
							return
						}
						a.SelectedBlocks.Clear()
						for i := 1; i < len(doc.Blocks); i++ {
							if !nfc.IsTrailerBlock(i) && doc.Blocks[i] != "" {
								a.SelectedBlocks.Add(i)
							}
						}
					})
					ui.Button("全选 (含0块与尾块)").Style(s.Padding(3, 9), s.FontSize(11.5)).OnClick(func() {
						doc := a.Doc.Peek()
						if doc == nil {
							return
						}
						for i, b := range doc.Blocks {
							if b != "" {
								a.SelectedBlocks.Add(i)
							}
						}
						a.WriteAllowBlock0.Set(true)
						a.WriteAllowTrail.Set(true)
					})
					ui.Button("清空勾选").Style(s.Padding(3, 9), s.FontSize(11.5)).OnClick(func() {
						a.SelectedBlocks.Clear()
					})
				})

				// Color legend bar
				ui.Row().Style(s.Gap(10), s.Wrap(true)).Children(func() {
					statusPill("块 0: UID + BCC + SAK/ATQA", colUIDBg, colUIDFg)
					statusPill("尾块: Key A", colKeyABg, colKeyAFg)
					statusPill("访问控制位", colACLBg, colACLFg)
					statusPill("Key B", colKeyBBg, colKeyBFg)
				})

				ui.Divider()

				ui.ScrollView().Style(s.Grow(1), s.Gap(4)).Children(func() {
					ui.Dynamic(func() {
						a.DocRevision.Get()
						doc := a.Doc.Get()
						if doc == nil {
							return
						}
						secs, err := nfc.NumSectors(len(doc.Blocks))
						if err != nil {
							return
						}
						for sec := range secs {
							sIdx := sec
							first, count, _ := nfc.SectorBlockRange(sIdx)
							sk := doc.GetSectorKeys(sIdx)

							ui.Row().Style(s.Padding(6, 8, 2), rowCenter).Children(func() {
								ui.Text(fmt.Sprintf("扇区 %02d", sIdx)).Style(s.FontSize(12), s.FontWeight(s.Bold))
								ui.Text(fmt.Sprintf("块 %d..%d · %s", first, first+count-1, sk.StatusLabel())).Style(tinyMutedStyle)
							})

							for blk := first; blk < first+count; blk++ {
								bIdx := blk
								hexStr := doc.Blocks[bIdx]
								a.renderBlockRow(bIdx, hexStr)
							}
						}
					})
				})
			})

			// Right: Block Inspector, Access Bits & Value Block Calculators, Write Panel
			ui.ScrollView().Style(s.Width(356), s.NoShrink(true), s.Height(s.Fill), s.Gap(12)).Children(func() {
				a.renderBlockInspector()
				a.renderWritePanel()
			})
		})
	})
}

func (a *App) renderBlockRow(bIdx int, hexStr string) {
	checked := ui.NewSignal(a.SelectedBlocks.PeekHas(bIdx))
	ui.Watch(func() bool { return a.SelectedBlocks.Has(bIdx) }, func(on, _ bool) {
		if checked.Peek() != on {
			checked.Set(on)
		}
	})
	ui.Watch(checked.Get, func(on, _ bool) {
		a.SelectedBlocks.Set(bIdx, on)
	})

	ui.Row().
		Style(s.Dynamic(func() s.Attr {
			active := a.EditingBlock.Get() == bIdx
			base := s.Of(
				s.Padding(5, 8),
				s.Gap(8),
				s.Radius(7),
				s.Align(s.Center),
				s.Cursor(s.CursorPointer),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
			)
			if active {
				return s.Of(base, s.Background(s.Palette.Accent.Alpha(0.13)), s.BorderWidth(1), s.BorderColor(s.Palette.Accent))
			}
			return base
		})).
		OnClick(func() {
			a.EditingBlock.Set(bIdx)
			a.BlockHexInput.Set(hexStr)
		}).
		Children(func() {
			ui.Checkbox(checked, "").Label(fmt.Sprintf("选择块 %d", bIdx))
			ui.Text(fmt.Sprintf("B%03d", bIdx)).Style(monoStyle, s.FontSize(11.5), s.Width(38), s.TextColor(s.Palette.TextMuted))

			if hexStr == "" {
				ui.Text("?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? (未读取)").Style(monoStyle, s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				return
			}
			raw, err := nfc.ParseHexBytes(hexStr, 16)
			if err != nil {
				ui.Text(hexStr).Style(monoStyle)
				return
			}

			switch {
			case bIdx == 0:
				ui.Text(nfc.FormatHexSpaced(raw[0:4])).Style(monoBoldStyle, s.FontSize(12), s.TextColor(colUIDFg))
				ui.Text(fmt.Sprintf("%02X", raw[4])).Style(monoBoldStyle, s.FontSize(12), s.TextColor(colBCCOkFg))
				ui.Text(nfc.FormatHexSpaced(raw[5:8])).Style(monoStyle, s.FontSize(12), s.TextColor(colKeyAFg))
				ui.Text(nfc.FormatHexSpaced(raw[8:16])).Style(monoStyle, s.FontSize(12))
			case nfc.IsTrailerBlock(bIdx):
				ui.Text(nfc.FormatHexSpaced(raw[0:6])).Style(monoStyle, s.FontSize(12), s.TextColor(colKeyAFg))
				ui.Text(nfc.FormatHexSpaced(raw[6:10])).Style(monoBoldStyle, s.FontSize(12), s.TextColor(colACLFg))
				ui.Text(nfc.FormatHexSpaced(raw[10:16])).Style(monoStyle, s.FontSize(12), s.TextColor(colKeyBFg))
			default:
				ui.Text(nfc.FormatHexSpaced(raw)).Style(monoStyle, s.FontSize(12), s.Grow(1))
				if val, _, ok := nfc.DecodeValueBlock(raw); ok {
					statusPill(fmt.Sprintf("值:%d", val), colBCCOkBg, colBCCOkFg)
				}
			}
		})
}

func (a *App) renderBlockInspector() {
	ui.Column().Style(cardStyle, s.Padding(14, 16), s.Gap(10)).Children(func() {
		ui.Text(func() string {
			b := a.EditingBlock.Get()
			sec, _ := nfc.SectorOfBlock(b)
			return fmt.Sprintf("块编辑器 · 扇区 %02d 块 %03d (%s)", sec, b, nfc.BlockRoleLabel(b))
		}).Style(s.FontSize(13.5), s.FontWeight(s.Bold))

		ui.TextInput(a.BlockHexInput).
			Key("classic-block-hex").
			Placeholder("32 位十六进制 (16 字节)").
			Style(monoBoldStyle)

		ui.Row().Style(rowWrap).Children(func() {
			ui.PrimaryButton("保存修改到该块").Key("btn-apply-block").OnClick(func() {
				b := a.EditingBlock.Peek()
				raw, err := nfc.ParseHexBytes(a.BlockHexInput.Peek(), 16)
				if err != nil {
					a.toast("块数据必须为 16 字节 (32 位 HEX): " + err.Error())
					return
				}
				doc := a.Doc.Peek()
				if doc == nil || b < 0 || b >= len(doc.Blocks) {
					return
				}
				doc.Blocks[b] = nfc.FormatHexUpper(raw)
				if b == 0 {
					a.S0RawBlock0.Set(doc.Blocks[0])
					a.SyncS0FieldsFromRaw(doc.Blocks[0])
				}
				a.DocRevision.Update(func(n int) int { return n + 1 })
				a.SelectedBlocks.Add(b)
				a.toast(fmt.Sprintf("已更新块 %d 并自动加入待写勾选", b))
			})

			ui.Button("填零 (00)").OnClick(func() {
				a.BlockHexInput.Set(strings.Repeat("0", 32))
			})
		})

		// Contextual helper depending on Block 0 / Trailer / Data Block
		ui.Dynamic(func() {
			b := a.EditingBlock.Get()
			hexVal := a.BlockHexInput.Get()
			raw, err := nfc.ParseHexBytes(hexVal, 16)

			if b == 0 {
				ui.Column().Style(subtleBoxStyle, s.Gap(6)).Children(func() {
					if err == nil {
						info, _ := nfc.InspectBlock0(raw)
						if info.BCCValid {
							ui.Text(fmt.Sprintf("✓ UID %s · BCC 0x%02X 校验正确 · SAK %02X", info.UIDHex, info.BCC, info.SAK)).
								Style(s.FontSize(12), s.TextColor(colBCCOkFg))
						} else {
							ui.Text(fmt.Sprintf("⚠ BCC 错误：当前 0x%02X，应为 0x%02X", info.BCC, info.ExpectedBCC)).
								Style(s.FontSize(12), s.TextColor(colDangerFg))
							ui.Button("修正块 0 BCC").OnClick(func() {
								if fixed, ferr := nfc.FixBlock0BCC(raw); ferr == nil {
									a.BlockHexInput.Set(nfc.FormatHexUpper(fixed))
								}
							})
						}
					}
					ui.Button("在 0 扇区专写台打开").OnClick(func() {
						if err == nil {
							a.S0RawBlock0.Set(nfc.FormatHexUpper(raw))
							a.SyncS0FieldsFromRaw(a.S0RawBlock0.Peek())
						}
						a.Page.Set(PageSector0)
					})
				})
				return
			}

			if nfc.IsTrailerBlock(b) {
				ui.Column().Style(subtleBoxStyle, s.Gap(6)).Children(func() {
					ui.Text("扇区尾块访问控制位解析").Style(s.FontSize(12), s.FontWeight(s.Bold))
					if err != nil {
						ui.Text("请输入完整 32 位尾块 HEX 以解析权限").Style(tinyMutedStyle)
					} else if ac, aerr := nfc.DecodeAccessBits(raw); aerr != nil {
						ui.Text("⚠ " + aerr.Error()).Style(s.FontSize(12), s.TextColor(colDangerFg))
					} else {
						for g := range 3 {
							ui.Text(fmt.Sprintf("数据组 %d: %s", g, ac.Descriptions[g])).Style(tinyMutedStyle)
						}
						ui.Text("尾块权限: " + ac.Descriptions[3]).Style(s.FontSize(11.5), s.TextColor(colACLFg))
					}
					ui.Row().Style(rowWrap).Children(func() {
						applyACL := func(conds [4]byte) {
							cur := make([]byte, 16)
							if err == nil {
								copy(cur, raw)
							} else {
								cur, _ = nfc.ParseHexBytes("FFFFFFFFFFFFFF078069FFFFFFFFFFFF", 16)
							}
							acl, _ := nfc.EncodeAccessBits(conds, 0x69)
							copy(cur[6:10], acl[:])
							a.BlockHexInput.Set(nfc.FormatHexUpper(cur))
						}
						ui.Button("出厂默认权限").Style(s.FontSize(11.5)).OnClick(func() { applyACL([4]byte{0, 0, 0, 1}) })
						ui.Button("A只读 / B可写").Style(s.FontSize(11.5)).OnClick(func() { applyACL([4]byte{4, 4, 4, 3}) })
					})
				})
				return
			}

			// Data block: ASCII & Value Block Codec
			ui.Column().Style(subtleBoxStyle, s.Gap(6)).Children(func() {
				ui.Text("数据块工具 · UTF-8 文本与电子钱包值块").Style(s.FontSize(12), s.FontWeight(s.Bold))
				if err == nil {
					if val, addr, ok := nfc.DecodeValueBlock(raw); ok {
						ui.Text(fmt.Sprintf("✓ 识别为标准电子钱包值块：数值 = %d，备份地址 = %d", val, addr)).
							Style(s.FontSize(12), s.TextColor(colBCCOkFg))
					}
				}
				ui.Row().Style(rowCenter).Children(func() {
					ui.TextInput(a.BlockASCIIInput).Placeholder("输入短文本 (最多16字节)").Style(s.Grow(1))
					ui.Button("转 HEX").Style(s.FontSize(11.5)).OnClick(func() {
						var buf [16]byte
						copy(buf[:], []byte(a.BlockASCIIInput.Peek()))
						a.BlockHexInput.Set(nfc.FormatHexUpper(buf[:]))
					})
				})
				ui.Row().Style(rowCenter).Children(func() {
					ui.TextInput(a.ValueIntInput).Placeholder("金额/整数").Style(monoStyle, s.Width(96))
					ui.TextInput(a.ValueAddrInput).Placeholder("地址").Style(monoStyle, s.Width(54))
					ui.Button("编码值块").Style(s.FontSize(11.5)).OnClick(func() {
						v, err1 := strconv.ParseInt(strings.TrimSpace(a.ValueIntInput.Peek()), 10, 32)
						ad, err2 := strconv.ParseUint(strings.TrimSpace(a.ValueAddrInput.Peek()), 10, 8)
						if err1 != nil || err2 != nil {
							a.toast("请输入合法的 32 位整数值与 0..255 地址字节")
							return
						}
						vb := nfc.EncodeValueBlock(int32(v), byte(ad))
						a.BlockHexInput.Set(nfc.FormatHexUpper(vb))
					})
				})
			})
		})
	})
}

func (a *App) renderWritePanel() {
	ui.Column().Style(cardStyle, s.Padding(14, 16), s.Gap(10)).Children(func() {
		ui.Text("写卡与防锁校验选项").Style(s.FontSize(13.5), s.FontWeight(s.Bold))
		ui.Checkbox(a.WriteAllowBlock0, "允许写入 0 扇区 0 块 (修改 UID)")
		ui.Checkbox(a.WriteAllowTrail, "允许写入扇区尾块 (密钥与访问位)")
		ui.Checkbox(a.UseGen1aFallback, "读卡遇到未知密钥时尝试 Gen1a 直通补齐")
		ui.Text("写后将逐块回读比对；若勾选 0 块，将按「先写普通扇区 → 再改 0 块重选新 UID → 最后写 0 扇区尾块」的安全顺序执行。").
			Style(tinyMutedStyle)

		ui.Row().Style(rowWrap).Children(func() {
			ui.Button("写入勾选块").Key("btn-write-selected").OnClick(func() {
				a.ActionWriteClassic(true, false)
			})
			ui.PrimaryButton("整卡写入").Key("btn-write-all").OnClick(func() {
				a.ActionWriteClassic(false, false)
			})
		})
	})
}

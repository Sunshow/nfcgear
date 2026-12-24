package app

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"nfcgear/internal/nfc"
)

func (a *App) pageKeys() {
	ui.ScrollView().Style(pageScrollStyle).Children(func() {
		ui.Box().Style(twoColGrid).Children(func() {
			sectionCard(
				"常用 6 字节密钥本 (Key Book)",
				"每行一个 12 位 HEX 密钥（支持 # 注释）；读卡、CUID 0 扇区写卡与格式化时按顺序优先匹配",
				func() {
					ui.Row().Style(rowWrap).Children(func() {
						ui.PrimaryButton("保存密钥本").Key("btn-save-keys").OnClick(func() {
							keys := nfc.ParseKeyDictionary(a.KeyBookText.Peek())
							if err := nfc.SaveUserKeys(keys); err != nil {
								a.toast("保存密钥本失败: " + err.Error())
								return
							}
							a.KeyBookText.Set(strings.Join(keys, "\n"))
							a.toast(fmt.Sprintf("已保存 %d 个唯一密钥至本地配置", len(keys)))
						})
						ui.Button("导入 .dic / .txt 字典").OnClick(func() { a.ActionImportKeyFile() })
						ui.Button("从当前转储提取").OnClick(func() {
							doc := a.Doc.Peek()
							if doc == nil {
								return
							}
							merged := nfc.MergeKeyLists(doc.AllKnownKeys(), a.ActiveKeys())
							a.KeyBookText.Set(strings.Join(merged, "\n"))
							_ = nfc.SaveUserKeys(merged)
							a.toast(fmt.Sprintf("已提取转储中的密钥，当前共 %d 个唯一密钥", len(merged)))
						})
						ui.Button("恢复内置默认").OnClick(func() {
							a.KeyBookText.Set(strings.Join(nfc.DefaultClassicKeys, "\n"))
						})
					})

					ui.TextArea(a.KeyBookText).
						Key("keybook-textarea").
						Placeholder("FFFFFFFFFFFF\nA0A1A2A3A4A5\nD3F7D3F7D3F7").
						Style(monoStyle, s.Height(340))

					ui.Text(func() string {
						keys := nfc.ParseKeyDictionary(a.KeyBookText.Get())
						return fmt.Sprintf("当前有效唯一密钥数：%d 个", len(keys))
					}).Style(tinyMutedStyle)
				},
			)

			sectionCard(
				"卡片扇区密钥快速检测矩阵",
				"只读验证当前感应区卡片各扇区的 Key A 与 Key B 匹配情况，不写入任何数据",
				func() {
					ui.Row().Style(rowWrap).Children(func() {
						ui.PrimaryButton("开始检测各扇区密钥").Key("btn-check-keys").OnClick(func() {
							a.ActionCheckSectorKeys()
						})
					})
					ui.ScrollView().Style(s.Height(365), subtleBoxStyle, s.Gap(4)).Children(func() {
						ui.Dynamic(func() {
							rows := a.SectorKeyCheck.Get()
							if len(rows) == 0 {
								ui.Text("将 MIFARE Classic 卡片放在读卡器上，点击「开始检测各扇区密钥」查看各扇区 Key A / Key B 状态。").
									Style(mutedTextStyle)
								return
							}
							for _, r := range rows {
								ui.Text(r).Style(monoStyle, s.FontSize(12)).Selectable()
							}
						})
					})
				},
			)
		})
	})
}

func (a *App) pageNTAG() {
	ui.ScrollView().Style(pageScrollStyle).Children(func() {
		ui.Box().Style(twoColGrid).Children(func() {
			// Left: NDEF Composer & Type 4 Smartphone Emulation
			sectionCard(
				"NDEF 智能标签制作与手机碰一碰模拟",
				"生成标准 NDEF 消息，可一键写入 NTAG213/215/216 标签，或直接让读卡器模拟为 Type 4 标签供手机触碰读取",
				func() {
					ui.Segmented(a.NDEFTab, "网址", "文本", "Wi-Fi", "电话", "名片", "应用").
						Key("ndef-tabs").
						Label("NDEF 类型")

					ui.Dynamic(func() {
						switch a.NDEFTab.Get() {
						case 0:
							ui.Field("目标网址 (URL)", func() {
								ui.TextInput(a.NDEFURL).Placeholder("https://example.com")
							})
						case 1:
							ui.Row().Style(rowCenter).Children(func() {
								ui.Text("语言码").Style(tinyMutedStyle)
								ui.TextInput(a.NDEFLang).Style(s.Width(72))
							})
							ui.Field("文本内容", func() {
								ui.TextArea(a.NDEFText).Style(s.Height(90))
							})
						case 2:
							ui.Field("Wi-Fi 名称 (SSID)", func() {
								ui.TextInput(a.NDEFWiFiSSID).Placeholder("Guest-WiFi")
							})
							ui.Checkbox(a.NDEFWiFiOpen, "开放式无密码网络")
							ui.Show(func() bool { return !a.NDEFWiFiOpen.Get() }, func() {
								ui.Field("Wi-Fi 密码 (WPA2-PSK)", func() {
									ui.TextInput(a.NDEFWiFiPass).Placeholder("输入密码")
								})
							})
						case 3:
							ui.Field("电话号码", func() {
								ui.TextInput(a.NDEFPhone).Placeholder("+86 100 0000 0000")
							})
						case 4:
							ui.Field("姓名", func() { ui.TextInput(a.NDEFVName).Placeholder("Example Name") })
							ui.Field("公司 / 组织", func() { ui.TextInput(a.NDEFVOrg).Placeholder("Example Org") })
							ui.Field("电话", func() { ui.TextInput(a.NDEFVTel).Placeholder("+86 100 0000 0000") })
							ui.Field("邮箱", func() { ui.TextInput(a.NDEFVEmail).Placeholder("user@example.com") })
						case 5:
							ui.Field("Android 应用包名 (AAR)", func() {
								ui.TextInput(a.NDEFAAR).Placeholder("com.example.app")
							})
						}
					})

					ui.Column().Style(subtleBoxStyle, s.Gap(4)).Children(func() {
						ui.Text(func() string {
							msg, summary, err := a.BuildActiveNDEF()
							if err != nil {
								return "待完善参数：" + err.Error()
							}
							tlv, _ := nfc.WrapType2TLV(msg)
							return fmt.Sprintf("✓ %s · NDEF %d 字节 (Type 2 TLV %d 字节 / %d 页)", summary, len(msg), len(tlv), (len(tlv)+3)/4)
						}).Style(s.FontSize(12))
					})

					ui.Row().Style(rowWrap).Children(func() {
						ui.PrimaryButton("写入 NTAG 标签").Key("btn-write-ntag").OnClick(func() {
							a.ActionWriteNDEFToNTAG()
						})
						ui.Button("手机碰一碰模拟 (Type 4)").Key("btn-emulate-ndef").OnClick(func() {
							a.ActionEmulateNDEFType4()
						})
					})
				},
			)

			// Right: NTAG Page Reader & Decoded NDEF Inspector
			sectionCard(
				"NTAG213 / 215 / 216 页面读取与解析",
				"自动识别芯片容量并提取用户区 NDEF 记录；需要改写 Magic NTAG 7 字节 UID 可前往「0 扇区专写」页",
				func() {
					ui.Row().Style(rowWrap).Children(func() {
						ui.TextInput(a.NTAGPassword).
							Placeholder("可选 4B PWD 密码 (8位HEX)").
							Style(monoStyle, s.Width(226))
						ui.PrimaryButton("读取 NTAG 标签").Key("btn-read-ntag").OnClick(func() {
							a.ActionReadNTAG()
						})
					})

					ui.Dynamic(func() {
						recs := a.NTAGRecords.Get()
						if len(recs) > 0 {
							ui.Column().Style(subtleBoxStyle, s.Gap(6)).Children(func() {
								ui.Text(fmt.Sprintf("解析到 %d 条 NDEF 记录", len(recs))).Style(s.FontSize(12.5), s.FontWeight(s.Bold))
								for _, rec := range recs {
									ui.Row().Style(s.Gap(8), s.Align(s.Start)).Children(func() {
										statusPill(rec.Summary, colUIDBg, colUIDFg)
										ui.Text(rec.Detail).Style(monoStyle, s.FontSize(12), s.Grow(1)).Selectable()
									})
								}
							})
						}
					})

					ui.ScrollView().Style(s.Height(260), subtleBoxStyle, s.Gap(3)).Children(func() {
						ui.Dynamic(func() {
							dump := a.NTAGDump.Get()
							if dump == nil {
								ui.Text("尚未读取 NTAG 页面数据").Style(mutedTextStyle)
								return
							}
							for p := range dump.TotalPages {
								role := "用户区"
								switch {
								case p <= 2:
									role = "UID/锁定位"
								case p == 3:
									role = "CC 能力容器"
								case p > dump.UserEnd:
									role = "配置/密码区"
								}
								raw := dump.Data[p*4 : (p+1)*4]
								ui.Text(fmt.Sprintf("P%03d  │  %s  │  %s", p, nfc.FormatHexSpaced(raw), role)).
									Style(monoStyle, s.FontSize(12)).Selectable()
							}
						})
					})
				},
			)
		})
	})
}

func (a *App) pageTools() {
	ui.ScrollView().Style(pageScrollStyle).Children(func() {
		sectionCard(
			"双转储逐块差异对比与安全合并",
			"对比两份卡片转储的每个扇区与字节差异；也支持将同一张卡的两次部分读取结果进行无冲突合并",
			func() {
				ui.Row().Style(rowWrap).Children(func() {
					ui.Button("转储 A：取自当前编辑器").OnClick(func() {
						if d := a.Doc.Peek(); d != nil {
							a.CompareDocA.Set(d.Clone())
							a.CompareNameA.Set("当前编辑器 (" + fallbackStr(d.Card.UID, "未命名") + ")")
							a.RecomputeDiff()
						}
					})
					ui.Button("选择文件 A…").OnClick(func() { a.ActionLoadCompareFile(false) })
					ui.PrimaryButton("选择对比文件 B…").Key("btn-load-diff-b").OnClick(func() { a.ActionLoadCompareFile(true) })
					ui.Button("合并 A+B 到编辑器").OnClick(func() { a.ActionMergeCompareDumps() })
					ui.Spacer()
					ui.Segmented(a.DiffLayout, "左右分栏", "统一视图").Label("差异视图")
				})

				ui.Row().Style(subtleBoxStyle, rowWrap).Children(func() {
					ui.Text(func() string { return "A: " + a.CompareNameA.Get() }).Style(s.FontWeight(s.Semibold), s.FontSize(12.5))
					ui.Text("↔").Style(mutedTextStyle)
					ui.Text(func() string { return "B: " + a.CompareNameB.Get() }).Style(s.FontWeight(s.Semibold), s.FontSize(12.5))
					ui.Spacer()
					statusPill(a.CompareSummary, colUIDBg, colUIDFg)
				})

				ui.Effect(func() {
					if a.DiffLayout.Get() == 1 {
						a.DiffState.Layout = editor.DiffUnified
					} else {
						a.DiffState.Layout = editor.DiffSplit
					}
				})

				editor.DiffView(a.DiffState).
					Label("转储十六进制差异视图").
					Style(s.FontSize(11.5), s.Height(270), s.Width(s.Fill), s.Radius(10), s.BorderWidth(1), s.BorderColor(s.Palette.Border))
			},
		)

		sectionCard(
			"本地自动归档备份库",
			"每次实卡读取均自动保存快照至本机应用目录，永不上传云端，随时一键恢复或载入对比",
			func() {
				ui.Row().Style(rowWrap).Children(func() {
					ui.Button("刷新归档列表").OnClick(func() { a.RefreshArchives() })
					ui.Button("打开本地数据目录").OnClick(func() {
						if dir, err := nfc.AppDataDir(); err == nil {
							go mygo.Shell.OpenPath(dir)
						}
					})
				})

				ui.Dynamic(func() {
					items := a.Archives.Get()
					if len(items) == 0 {
						ui.Text("暂无本地实卡读取归档记录（完成一次实卡读取后将自动保存在此处）。").Style(mutedTextStyle)
						return
					}
					ui.Column().Style(s.Gap(6)).Children(func() {
						for _, entry := range items {
							it := entry
							ui.Row().Style(subtleBoxStyle, s.Padding(8, 12), rowWrap).Children(func() {
								statusPill(fallbackStr(it.UID, "CARD"), colUIDBg, colUIDFg)
								ui.Column().Style(s.Grow(1), s.Gap(1), s.MinWidth(180)).Children(func() {
									ui.Text(it.Name).Style(monoBoldStyle, s.FontSize(12.5))
									ui.Text(fmt.Sprintf("%s · %s · %d B", fallbackStr(it.Family, "MIFARE Classic"), it.UpdatedAt, it.SizeBytes)).
										Style(tinyMutedStyle)
								})
								ui.Button("载入编辑器").Style(s.FontSize(12)).OnClick(func() {
									a.LoadFileFromPath(it.Path)
									a.Page.Set(PageClassic)
								})
								ui.Button("设为对比 B").Style(s.FontSize(12)).OnClick(func() {
									if doc, err := nfc.LoadDocumentFile(it.Path); err == nil {
										a.CompareDocB.Set(doc)
										a.CompareNameB.Set(it.Name)
										a.RecomputeDiff()
									}
								})
							})
						}
					})
				})
			},
		)
	})
}

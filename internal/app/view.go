package app

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"
)

type navItem struct {
	ID    string
	Label string
	Icon  *ui.SVG
	Badge func(*App) string
}

var sidebarGroups = []struct {
	Title string
	Items []navItem
}{
	{
		Title: "核心工作台",
		Items: []navItem{
			{ID: PageOverview, Label: "设备与识卡", Icon: iconScan},
			{ID: PageSector0, Label: "0 扇区 / UID 专写", Icon: iconSector0, Badge: func(*App) string { return "核心" }},
			{ID: PageClassic, Label: "整卡读写与编辑", Icon: iconGrid, Badge: func(a *App) string {
				a.DocRevision.Get()
				if d := a.Doc.Get(); d != nil {
					return fmt.Sprintf("%dB", len(d.Blocks))
				}
				return ""
			}},
		},
	},
	{
		Title: "卡片工坊",
		Items: []navItem{
			{ID: PageKeys, Label: "密钥本与检测", Icon: iconKey},
			{ID: PageNTAG, Label: "NTAG 与 NDEF", Icon: iconNtag},
			{ID: PageTools, Label: "转储对比与归档", Icon: iconCompare, Badge: func(a *App) string {
				if n := len(a.Archives.Get()); n > 0 {
					return fmt.Sprintf("%d", n)
				}
				return ""
			}},
		},
	},
}

func pageTitleOf(id string) string {
	switch id {
	case PageSector0:
		return "0 扇区 / UID 专写工作台"
	case PageClassic:
		return "MIFARE Classic 整卡读写与十六进制编辑"
	case PageKeys:
		return "常用密钥本管理与扇区匹配检测"
	case PageNTAG:
		return "NTAG21x 读写与 NDEF 手机碰一碰模拟"
	case PageTools:
		return "卡片转储差异对比、合并与本地归档"
	default:
		return "设备连接与智能识卡中心"
	}
}

// View builds the retained MyGo native GPU interface tree for NFCGear.
func (a *App) View() {
	c := ui.Current()

	// Follow theme selection (System / Light / Dark)
	ui.Effect(func() {
		switch a.ThemeMode.Get() {
		case "light":
			c.SetTheme(ui.LightTheme().WithPreferences(c.Preferences()))
		case "dark":
			c.SetTheme(ui.DarkTheme().WithPreferences(c.Preferences()))
		}
	})

	vibrant := c.Vibrancy()
	c.Root().Style(s.Dynamic(func() s.Attr {
		if vibrant.Get() {
			return s.Background(s.Transparent)
		}
		return s.Attr{}
	})).OnFileDrop(func(files []string) {
		if len(files) > 0 {
			a.LoadFileFromPath(files[0])
		}
	})

	// Global keyboard shortcuts
	ui.Shortcut(ui.Cmd, ui.KeyR, func() { a.ActionScanCard() })
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyR, func() { a.ActionToggleWatch() })
	ui.Shortcut(ui.Cmd, ui.KeyO, func() { a.ActionImportDump() })
	ui.Shortcut(ui.Cmd, ui.KeyS, func() { a.ActionExportDump(".json") })
	ui.Shortcut(ui.Cmd, ui.KeyK, func() { a.Palette.Open.Set(true) })
	ui.Shortcut(ui.Cmd, ui.Key1, func() { a.Page.Set(PageOverview) })
	ui.Shortcut(ui.Cmd, ui.Key2, func() { a.Page.Set(PageSector0) })
	ui.Shortcut(ui.Cmd, ui.Key3, func() { a.Page.Set(PageClassic) })
	ui.Shortcut(ui.Cmd, ui.Key4, func() { a.Page.Set(PageKeys) })
	ui.Shortcut(ui.Cmd, ui.Key5, func() { a.Page.Set(PageNTAG) })
	ui.Shortcut(ui.Cmd, ui.Key6, func() { a.Page.Set(PageTools) })

	ui.Row().Style(rootRowStyle).Children(func() {
		a.renderSidebar(vibrant)
		ui.Box().Style(s.Width(1), s.Background(s.Palette.Border))
		ui.Column().Style(mainColStyle).Children(func() {
			a.renderTopBar(c.TitleBar())
			ui.Divider()
			ui.Column().Style(s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Dynamic(func() {
					switch a.Page.Get() {
					case PageSector0:
						a.pageSector0()
					case PageClassic:
						a.pageClassic()
					case PageKeys:
						a.pageKeys()
					case PageNTAG:
						a.pageNTAG()
					case PageTools:
						a.pageTools()
					default:
						a.pageOverview()
					}
				})
			})
			a.renderBottomDrawer()
		})
	})

	a.renderConfirmDialog()
	a.renderCommandPalette()
}

func (a *App) renderSidebar(vibrant ui.Reader[bool]) {
	ui.Column().Style(s.Dynamic(func() s.Attr {
		base := s.Of(s.Width(sidebarWidth), s.NoShrink(true), s.Height(s.Fill))
		if vibrant.Get() {
			return s.Of(base, s.Background(colSidebarBg))
		}
		return s.Of(base, s.Background(s.Palette.Surface))
	})).Children(func() {
		// Inset draggable title bar area above sidebar (for macOS traffic lights)
		ui.Box().Style(s.Height(titleBarHeight), s.NoShrink(true)).DragWindow()

		// Brand header card inside sidebar
		ui.Row().Style(s.Padding(4, 16, 12), s.Gap(10), s.Align(s.Center)).Children(func() {
			ui.Image(brandBadgeSVG).Style(s.Width(34), s.Height(34), s.NoShrink(true))
			ui.Column().Style(s.Gap(1), s.MinWidth(0)).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
					ui.Text("NFCGear").Style(s.FontSize(15.5), s.FontWeight(s.Bold))
					ui.Badge("Pro")
				})
				ui.Text(func() string {
					if a.Connected.Get() {
						return a.FirmwareText.Get()
					}
					return "PN532 / PCR532 桌面端"
				}).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		})

		ui.Sidebar(a.Page, func() {
			for _, grp := range sidebarGroups {
				ui.SidebarSection(grp.Title, nil, func() {
					for _, item := range grp.Items {
						it := item
						el := ui.SidebarItem(it.ID, it.Icon, it.Label).Key("nav-" + it.ID)
						if it.Badge != nil {
							el.Children(func() {
								ui.Show(func() bool { return it.Badge(a) != "" }, func() {
									ui.Badge(func() string { return it.Badge(a) })
								})
							})
						}
					}
				})
			}
		}).Label("主导航").Style(s.Dynamic(func() s.Attr {
			if vibrant.Get() {
				return s.Of(s.Grow(1), s.Background(s.Transparent))
			}
			return s.Grow(1)
		}))

		// Active Card Quick Pill at bottom of sidebar
		ui.Column().Style(s.Padding(10, 14, 14), s.Gap(6)).Children(func() {
			ui.Column().Style(subtleBoxStyle, s.Padding(10, 12), s.Gap(4)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Box().Style(s.Dynamic(func() s.Attr {
						col := s.Palette.TextMuted
						if a.Watching.Get() {
							if a.CardInField.Get() {
								col = s.Palette.Success
							} else {
								col = s.Palette.Accent
							}
						} else if a.HasCard.Get() {
							col = s.Palette.Success
						}
						return s.Of(s.Width(8), s.Height(8), s.Radius(4), s.Background(col), s.NoShrink(true))
					}))
					ui.Text(func() string {
						if a.HasCard.Get() {
							return "当前卡片 · " + a.CurrentCard.Get().UID
						}
						if a.Watching.Get() {
							return "连续寻卡中…"
						}
						return "尚未识别卡片"
					}).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
				})
				ui.Text(func() string {
					watching := a.Watching.Get()
					paused := a.WatchPaused.Get()
					inField := a.CardInField.Get()
					hasCard := a.HasCard.Get()
					card := a.CurrentCard.Get()
					if watching {
						if paused {
							return "已自动让位 (执行读写任务中)"
						}
						if inField && hasCard {
							return fmt.Sprintf("在场 · SAK %s · ATQA %s", card.SAK, card.ATQA)
						}
						if hasCard {
							return "卡片已移开 · 等待下一张卡"
						}
						return "请将卡片放入感应区 (⇧⌘R 停止)"
					}
					if hasCard {
						return fmt.Sprintf("SAK %s · ATQA %s", card.SAK, card.ATQA)
					}
					return "⌘R 单次识卡 · ⇧⌘R 连续检测"
				}).Style(tinyMutedStyle, s.SingleLine(true))
			})
		})
	})
}

func (a *App) renderTopBar(bar ui.Reader[ui.TitleBar]) {
	ui.Row().Style(s.Dynamic(func() s.Attr {
		return s.Of(
			s.Height(titleBarHeight),
			s.NoShrink(true),
			s.Align(s.Center),
			s.Gap(8),
			s.Padding(0, bar.Get().Right+16, 0, 18),
		)
	})).DragWindow().Children(func() {
		ui.Text(func() string { return pageTitleOf(a.Page.Get()) }).
			Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.SingleLine(true))

		ui.Spacer()

		// Serial Port Selector + Baud + Refresh + Continuous Watch + Scan/Stop
		ui.SelectNamed(a.SelectedPort, a.PortOptions, a.PortDisplayName).
			Label("串口设备").
			Key("port-select").
			Style(s.Width(215)).
			OnChange(func() { a.RestartWatchIfActive() })

		ui.Select(a.BaudRate, []string{"115200", "230400", "57600", "38400", "19200", "9600"}).
			Label("波特率").
			Style(s.Width(88)).
			OnChange(func() { a.RestartWatchIfActive() })

		ui.Button("刷新").
			Key("btn-refresh-ports").
			Tooltip("重新扫描本机 USB 串口设备").
			OnClick(func() {
				a.RefreshPorts()
				a.toast("已刷新串口设备列表")
			})

		ui.Show(func() bool { return !a.Busy.Get() }, func() {
			ui.Show(func() bool { return a.Watching.Get() }, func() {
				ui.Button(func() string {
					return fmt.Sprintf("● 连续中 (%d)", a.WatchCount.Get())
				}).
					Key("btn-stop-watch").
					Style(watchActiveBtnStyle).
					Tooltip("正在驻留连续寻卡（点击写卡自动让位），点击停止 (⇧⌘R)").
					OnClick(func() { a.ActionToggleWatch() })
			}, func() {
				ui.Button("连续检测").
					Key("btn-start-watch").
					Tooltip("开启驻留连续检测读卡：放卡即识、写卡自动让位 (⇧⌘R)").
					OnClick(func() { a.ActionToggleWatch() })
			})

			ui.PrimaryButton("连接并识卡").
				Key("btn-scan-card").
				Tooltip("单次唤醒 PN532/PCR532 并识别感应区卡片 (⌘R)").
				OnClick(func() { a.ActionScanCard() })
		}, func() {
			ui.Button("停止任务").
				Key("btn-stop-task").
				Style(dangerBtnStyle).
				OnClick(func() { a.StopActiveTask() })
		})

		ui.Button("⌘K").
			Key("btn-cmd-palette").
			Tooltip("打开快捷命令面板 (⌘K / Ctrl+K)").
			OnClick(func() { a.Palette.Open.Set(true) })
	})
}

func (a *App) renderBottomDrawer() {
	c := ui.Current()
	ui.Column().Style(s.NoShrink(true), s.Background(colSubtleBg)).Children(func() {
		ui.Show(func() bool { return a.Busy.Get() }, func() {
			ui.ProgressBar(a.Progress).Style(s.Height(3), s.Radius(0), s.Width(s.Fill)).Label("任务进度")
		})
		ui.Divider()
		ui.Row().Style(s.Padding(7, 16), s.Gap(10), s.Align(s.Center)).Children(func() {
			ui.Show(func() bool { return a.Busy.Get() || (a.Watching.Get() && !a.WatchPaused.Get()) }, func() {
				ui.Spinner().Style(s.Width(14), s.Height(14))
			}, func() {
				ui.Icon(iconLog).Style(s.TextColor(s.Palette.TextMuted))
			})

			ui.Text(a.StatusLine).
				Style(s.FontSize(12), s.Grow(1), s.SingleLine(true))

			ui.Checkbox(a.WatchAutoRead, "放卡自动读整卡/NDEF").
				Key("chk-watch-autoread").
				Style(s.FontSize(11.5))

			ui.Checkbox(a.ShowSystemPorts, "显示系统内置端口").
				Style(s.FontSize(11.5)).
				OnChange(func() { a.RefreshPorts() })

			ui.Button(func() string {
				if a.LogOpen.Get() {
					return "收起日志"
				}
				return fmt.Sprintf("通信日志 (%d)", len(a.Logs.Get()))
			}).Key("btn-toggle-logs").Style(s.Padding(3, 10), s.FontSize(12)).OnClick(func() {
				a.LogOpen.Set(!a.LogOpen.Peek())
			})
		})

		ui.Show(func() bool { return a.LogOpen.Get() }, func() {
			ui.Divider()
			ui.Column().Style(s.Height(155), s.Padding(8, 16), s.Gap(6), s.Background(s.Palette.Background)).Children(func() {
				ui.Row().Style(rowCenter).Children(func() {
					ui.Text("实时设备与射频操作日志").Style(s.FontSize(12), s.FontWeight(s.Bold), s.Grow(1))
					ui.Button("复制全部").Style(s.Padding(2, 9), s.FontSize(11.5)).OnClick(func() {
						c.Clipboard().SetText(strings.Join(a.Logs.Peek(), "\n"))
						c.Toast("已复制操作日志到剪贴板")
					})
					ui.Button("清空").Style(s.Padding(2, 9), s.FontSize(11.5)).OnClick(func() {
						a.Logs.Set([]string{})
					})
				})
				ui.ScrollView().Style(s.Grow(1), s.Padding(6, 8), s.Radius(8), s.Background(colSubtleBg), s.Gap(3)).Children(func() {
					ui.Dynamic(func() {
						lines := a.Logs.Get()
						if len(lines) == 0 {
							ui.Text("暂无日志记录").Style(tinyMutedStyle)
							return
						}
						for _, ln := range lines {
							ui.Text(ln).Style(monoStyle, s.FontSize(11.5)).Selectable()
						}
					})
				})
			})
		})
	})
}

func (a *App) renderConfirmDialog() {
	ui.Dialog(a.ConfirmOpen, func(panel ui.Element) {
		panel.Style(s.Width(520), s.MaxWidth(560), s.Padding(22, 24), s.Gap(14), s.Radius(14))
		spec := a.ConfirmData.Peek()

		ui.Column().Style(s.Gap(4)).Children(func() {
			ui.Text(spec.Title).Style(s.FontSize(17), s.FontWeight(s.Bold))
			if spec.Subtitle != "" {
				ui.Text(spec.Subtitle).Style(mutedTextStyle)
			}
		})

		if len(spec.Items) > 0 {
			ui.Column().Style(subtleBoxStyle, s.Gap(7)).Children(func() {
				for _, kv := range spec.Items {
					ui.Row().Style(s.Gap(10), s.Align(s.Start)).Children(func() {
						ui.Text(kv[0]).Style(s.Width(118), s.NoShrink(true), tinyMutedStyle)
						ui.Text(kv[1]).Style(monoStyle, s.FontSize(12), s.Grow(1)).Selectable()
					})
				}
			})
		}

		if spec.Warning != "" {
			bg, fg := colUIDBg, colUIDFg
			if spec.Destructive {
				bg, fg = colDangerBg, colDangerFg
			} else if strings.Contains(spec.Warning, "注意") || strings.Contains(spec.Warning, "警告") {
				bg, fg = colWarnBg, colWarnFg
			}
			ui.Row().Style(s.Padding(10, 12), s.Radius(8), s.Background(bg), s.TextColor(fg)).Children(func() {
				ui.Text(spec.Warning).Style(s.FontSize(12), s.Grow(1))
			})
		}

		ui.Row().Style(s.Justify(s.End), s.Gap(10)).Children(func() {
			ui.Button("取消").Key("confirm-cancel").OnClick(func() {
				a.ConfirmOpen.Set(false)
			})
			actionText := fallbackStr(spec.ActionLabel, "确认执行")
			btn := ui.PrimaryButton(actionText).Key("confirm-accept")
			if spec.Destructive {
				btn.Style(s.Background(s.Palette.Danger), s.TextColor(s.RGB(255, 255, 255)))
			}
			btn.OnClick(func() {
				a.ConfirmOpen.Set(false)
				if spec.OnConfirm != nil {
					spec.OnConfirm()
				}
			})
		})
	})
}

func (a *App) renderCommandPalette() {
	items := []command.Item{
		{ID: "nav:overview", Title: "前往：设备与识卡", Detail: "连接读卡器、查看芯片 UID / SAK / ATQA 与 125kHz 低频读卡", Keywords: "scan device uid 识卡"},
		{ID: "nav:sector0", Title: "前往：0 扇区 / UID 专写", Detail: "Gen1a / CUID / UFUID / FUID / Gen3 / 救砖与封卡工作台", Keywords: "sector 0 block 0 uid cuid ufuid 0扇区"},
		{ID: "nav:classic", Title: "前往：整卡读写与编辑", Detail: "MIFARE Classic 1K/4K 十六进制编辑、值块与访问控制位计算", Keywords: "classic mfd dump hex 读写"},
		{ID: "nav:keys", Title: "前往：密钥本与检测", Detail: "管理常用 6 字节密钥并检测卡片各扇区密钥", Keywords: "key dict 密钥"},
		{ID: "nav:ntag", Title: "前往：NTAG 与 NDEF", Detail: "NTAG213/215/216 读写、URL/Wi-Fi NDEF 与手机碰一碰模拟", Keywords: "ntag ndef wifi url emulate"},
		{ID: "nav:tools", Title: "前往：转储对比与归档", Detail: "双文件逐块差异对比、合并部分转储与历史备份", Keywords: "diff compare merge archive 对比 归档"},
		{ID: "act:scan", Title: "动作：立即连接并识卡 (⌘R)", Detail: "单次唤醒 PN532/PCR532 并探测卡片特性", Keywords: "scan connect 识卡"},
		{ID: "act:watch", Title: "动作：开启 / 停止连续检测读卡模式 (⇧⌘R)", Detail: "驻留寻卡、放卡即识，执行写卡/格式化操作时自动让位并在完成后恢复", Keywords: "watch continuous auto poll 连续 自动 寻卡"},
		{ID: "act:watch-autoread", Title: "动作：连续检测并自动读取整卡 / NDEF", Detail: "开启连续检测并勾选放卡自动读 M1 全扇区归档 / NTAG NDEF", Keywords: "watch autoread continuous read 连续读卡 自动读整卡"},
		{ID: "act:read", Title: "动作：读取 MIFARE Classic 整卡", Detail: "使用密钥本读取全盘数据并自动本地归档", Keywords: "read dump 读卡"},
		{ID: "act:open", Title: "动作：导入卡片转储文件 (⌘O)", Detail: "支持 JSON / MFD / BIN / DUMP / MCT / EML", Keywords: "open import 导入"},
		{ID: "act:save", Title: "动作：导出当前转储 (⌘S)", Detail: "保存为 JSON / MFD / BIN / MCT / EML", Keywords: "save export 导出"},
	}
	command.Palette(a.Palette, items, func(id string) {
		switch id {
		case "nav:overview":
			a.Page.Set(PageOverview)
		case "nav:sector0":
			a.Page.Set(PageSector0)
		case "nav:classic":
			a.Page.Set(PageClassic)
		case "nav:keys":
			a.Page.Set(PageKeys)
		case "nav:ntag":
			a.Page.Set(PageNTAG)
		case "nav:tools":
			a.Page.Set(PageTools)
		case "act:scan":
			a.ActionScanCard()
		case "act:watch":
			a.ActionToggleWatch()
		case "act:watch-autoread":
			a.WatchAutoRead.Set(true)
			if !a.Watching.Peek() {
				a.StartWatch()
			}
		case "act:read":
			a.Page.Set(PageClassic)
			a.ActionReadClassic()
		case "act:open":
			a.ActionImportDump()
		case "act:save":
			a.ActionExportDump(".json")
		}
	})
}

package main

import (
	"log"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/locales/zh-Hans"
	"github.com/egoist/mygo/ui"

	"nfcgear/internal/app"
)

func main() {
	mygo.App.SetName("NFCGear")
	mygo.App.SetLanguages("zh-Hans", "en")

	state := app.New()

	mygo.App.WhenReady(func() {
		mygo.App.SetMenu(mygo.NewMenu([]*mygo.MenuItem{
			{Role: mygo.RoleAppMenu},
			{Label: "文件", Submenu: []*mygo.MenuItem{
				{Label: "连接并识卡", Accelerator: "CmdOrCtrl+R", Click: func(*mygo.MenuItem, *mygo.Window) {
					state.ActionScanCard()
				}},
				{Label: "开启 / 停止连续检测", Accelerator: "CmdOrCtrl+Shift+R", Click: func(*mygo.MenuItem, *mygo.Window) {
					state.ActionToggleWatch()
				}},
				mygo.Separator(),
				{Label: "导入卡片转储…", Accelerator: "CmdOrCtrl+O", Click: func(*mygo.MenuItem, *mygo.Window) {
					state.ActionImportDump()
				}},
				{Label: "导出 JSON 转储…", Accelerator: "CmdOrCtrl+S", Click: func(*mygo.MenuItem, *mygo.Window) {
					state.ActionExportDump(".json")
				}},
				{Label: "导出二进制 MFD/BIN…", Accelerator: "CmdOrCtrl+Shift+S", Click: func(*mygo.MenuItem, *mygo.Window) {
					state.ActionExportDump(".mfd")
				}},
				mygo.Separator(),
				{Role: mygo.RoleClose},
			}},
			{Role: mygo.RoleEditMenu},
			{Label: "视图", Submenu: []*mygo.MenuItem{
				{Label: "设备与识卡", Accelerator: "CmdOrCtrl+1", Click: func(*mygo.MenuItem, *mygo.Window) { state.Page.Set(app.PageOverview) }},
				{Label: "0 扇区 / UID 专写", Accelerator: "CmdOrCtrl+2", Click: func(*mygo.MenuItem, *mygo.Window) { state.Page.Set(app.PageSector0) }},
				{Label: "整卡读写与编辑", Accelerator: "CmdOrCtrl+3", Click: func(*mygo.MenuItem, *mygo.Window) { state.Page.Set(app.PageClassic) }},
				{Label: "密钥本与检测", Accelerator: "CmdOrCtrl+4", Click: func(*mygo.MenuItem, *mygo.Window) { state.Page.Set(app.PageKeys) }},
				{Label: "NTAG 与 NDEF", Accelerator: "CmdOrCtrl+5", Click: func(*mygo.MenuItem, *mygo.Window) { state.Page.Set(app.PageNTAG) }},
				{Label: "转储对比与归档", Accelerator: "CmdOrCtrl+6", Click: func(*mygo.MenuItem, *mygo.Window) { state.Page.Set(app.PageTools) }},
				mygo.Separator(),
				{Label: "命令面板…", Accelerator: "CmdOrCtrl+K", Click: func(*mygo.MenuItem, *mygo.Window) { state.Palette.Open.Set(true) }},
			}},
			{Role: mygo.RoleWindowMenu},
		}))

		openMainWindow(state)
	})

	mygo.App.OnActivate(func(hasVisible bool) {
		if !hasVisible && state.Win == nil {
			openMainWindow(state)
		}
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

func openMainWindow(state *app.App) {
	win := mygo.NewWindow(mygo.WindowOptions{
		Title:          "NFCGear",
		Width:          1260,
		Height:         820,
		MinWidth:       980,
		MinHeight:      640,
		StateKey:       "nfcgear-main",
		TitleBarStyle:  mygo.TitleBarHiddenInset,
		TitleBarHeight: 52,
		Vibrancy:       mygo.VibrancySidebar,
		Content:        ui.View(state.View),
	})
	win.OnClosed(func() {
		state.StopActiveTask()
		state.StopWatch("")
		state.Win = nil
	})
	state.Win = win
}

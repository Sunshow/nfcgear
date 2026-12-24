package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"
	"github.com/egoist/mygo/ui/editor"

	"nfcgear/internal/nfc"
	"nfcgear/internal/serialx"
)

// Navigation page IDs.
const (
	PageOverview = "overview"
	PageSector0  = "sector0"
	PageClassic  = "classic"
	PageKeys     = "keys"
	PageNTAG     = "ntag"
	PageTools    = "tools"
)

// ConfirmSpec holds details for the pre-write safety confirmation dialog.
type ConfirmSpec struct {
	Title       string
	Subtitle    string
	Items       [][2]string
	Warning     string
	ActionLabel string
	Destructive bool
	OnConfirm   func()
}

// App holds the reactive UI signals and hardware coordination state of NFCGear.
type App struct {
	Win     *mygo.Window
	Opener  serialx.Opener // nil uses physical serialx.Open; tests can inject a virtual transport
	Palette *command.State

	// Navigation & Appearance
	Page      *ui.Signal[string]
	ThemeMode *ui.Signal[string] // "system", "light", "dark"

	// Serial & Reader Connection
	Ports           *ui.Signal[[]serialx.PortInfo]
	PortOptions     *ui.Signal[[]string]
	SelectedPort    *ui.Signal[string]
	BaudRate        *ui.Signal[string]
	ShowSystemPorts *ui.Signal[bool]
	FirmwareText    *ui.Signal[string]
	Connected       *ui.Signal[bool]

	// Active Card & Continuous Watch State
	CurrentCard       *ui.Signal[nfc.CardInfo]
	HasCard           *ui.Signal[bool]
	CardInField       *ui.Signal[bool]
	LowFreqInfo       *ui.Signal[string]
	Watching          *ui.Signal[bool]
	WatchPaused       *ui.Signal[bool]
	WatchAutoRead     *ui.Signal[bool]
	WatchCount        *ui.Signal[int]
	WatchPollInterval time.Duration // defaults to 240ms when <= 0

	// Task & Log Console State
	uiMu            sync.Mutex
	taskMu          sync.Mutex
	watchingEnabled bool
	activeCancel    *atomic.Bool
	watchLoopCancel *atomic.Bool
	watchLoopDone   chan struct{}
	Busy         *ui.Signal[bool]
	TaskName     *ui.Signal[string]
	Progress     *ui.Signal[float64]
	StatusLine   *ui.Signal[string]
	LogOpen      *ui.Signal[bool]
	Logs         *ui.Signal[[]string]

	// Sector 0 / UID Dedicated Studio
	S0ModeIndex     *ui.Signal[int]    // 0:Auto, 1:Gen1a, 2:CUID, 3:UFUID, 4:FUID, 5:Gen3, 6:Gen1aRescue, 7:MagicNTAG
	S0UIDInput      *ui.Signal[string] // 8 hex chars (or 14 for Magic NTAG)
	S0SAKInput      *ui.Signal[string] // 2 hex chars
	S0ATQAInput     *ui.Signal[string] // 4 hex chars
	S0MfgInput      *ui.Signal[string] // 16 hex chars
	S0RawBlock0     *ui.Signal[string] // 32 hex chars
	S0WriteBlock12  *ui.Signal[bool]
	S0WriteTrailer  *ui.Signal[bool]
	S0LockUFUID     *ui.Signal[bool]
	S0Block1Hex     *ui.Signal[string]
	S0Block2Hex     *ui.Signal[string]
	S0Block3Hex     *ui.Signal[string]
	s0Syncing       bool

	// Classic Full Card Read / Write / Hex Editor
	Doc              *ui.Signal[*nfc.CardDocument]
	DocRevision      *ui.Signal[int]
	CapacityChoice   *ui.Signal[string] // "auto", "64", "256", "128", "20"
	SectorFilter     *ui.Signal[string]
	SelectedBlocks   *ui.Set[int]
	EditingBlock     *ui.Signal[int]
	BlockHexInput    *ui.Signal[string]
	BlockASCIIInput  *ui.Signal[string]
	ValueIntInput    *ui.Signal[string]
	ValueAddrInput   *ui.Signal[string]
	WriteAllowBlock0 *ui.Signal[bool]
	WriteAllowTrail  *ui.Signal[bool]
	UseGen1aFallback *ui.Signal[bool]

	// Key Book Manager
	KeyBookText    *ui.Signal[string]
	SectorKeyCheck *ui.Signal[[]string]

	// NTAG & NDEF Studio
	NTAGPassword *ui.Signal[string]
	NTAGDump     *ui.Signal[*nfc.NTAGDump]
	NTAGRecords  *ui.Signal[[]nfc.NDEFParsedRecord]
	NDEFTab      *ui.Signal[int] // 0:URL, 1:Text, 2:WiFi, 3:Phone, 4:vCard, 5:Android
	NDEFURL      *ui.Signal[string]
	NDEFText     *ui.Signal[string]
	NDEFLang     *ui.Signal[string]
	NDEFWiFiSSID *ui.Signal[string]
	NDEFWiFiPass *ui.Signal[string]
	NDEFWiFiOpen *ui.Signal[bool]
	NDEFPhone    *ui.Signal[string]
	NDEFVName    *ui.Signal[string]
	NDEFVOrg     *ui.Signal[string]
	NDEFVTel     *ui.Signal[string]
	NDEFVEmail   *ui.Signal[string]
	NDEFAAR      *ui.Signal[string]

	// Dump Compare & Local Archives
	CompareDocA    *ui.Signal[*nfc.CardDocument]
	CompareDocB    *ui.Signal[*nfc.CardDocument]
	CompareNameA   *ui.Signal[string]
	CompareNameB   *ui.Signal[string]
	CompareSummary *ui.Signal[string]
	CompareDiffs   *ui.Signal[[]nfc.BlockDiff]
	DiffState      *editor.DiffState
	DiffLayout     *ui.Signal[int] // 0: Split, 1: Unified
	Archives       *ui.Signal[[]nfc.ArchiveEntry]

	// Safety Confirmation Modal
	ConfirmOpen *ui.Signal[bool]
	ConfirmData *ui.Signal[ConfirmSpec]
}

var s0Modes = []struct {
	Mode  nfc.MagicCardMode
	Label string
	Desc  string
}{
	{nfc.MagicAuto, "智能自动 (推荐)", "自动检测 Gen1a/UFUID 直通指令，否则执行二代 CUID 常规认证直写或三代 APDU"},
	{nfc.MagicGen1a, "一代 UID (Gen1a)", "使用 0x40(7)+0x43 直通序列免密改写 0 块，可反复擦写"},
	{nfc.MagicCUID, "二代 CUID 直写", "使用 0 扇区密钥常规认证写入 0 块，写后自动重置射频并重选新 UID 校验"},
	{nfc.MagicUFUID, "UFUID 可封口卡", "直通写入 0 块，支持全部数据校验无误后执行永久封卡锁定"},
	{nfc.MagicFUID, "FUID 一次性固化卡", "常规认证直写 0 块；注意：首次成功写入后芯片将自动永久冻结 0 块"},
	{nfc.MagicGen3APDU, "三代 Gen3 APDU", "通过 90 F0 CC CC 10 指令改写 0 块数据"},
	{nfc.MagicGen1aRescue, "Gen1a 免选卡救砖", "无需防冲突选卡直接唤醒强写 0 块，专用于修复 BCC 写错导致无法识卡的一代 UID 卡"},
	{nfc.MagicNTAG, "Magic NTAG (7B)", "自动计算 BCC0/BCC1 并安全改写可改写 NTAG21x 标签页 0~2 的 7 字节 UID"},
}

// New constructs an initialized App with factory blank dump and loaded user key book.
func New() *App {
	blankDoc, _ := nfc.NewBlankFactoryDocument(64, "3A7F21C4")
	savedKeys := nfc.LoadSavedUserKeys()
	bufA := editor.NewBuffer(blankDoc.ToPrettyHexText())
	bufB := editor.NewBuffer(blankDoc.ToPrettyHexText())

	a := &App{
		Palette:         command.NewState(),
		Page:            ui.NewSignal(PageOverview),
		ThemeMode:       ui.NewSignal("system"),
		Ports:           ui.NewSignalFunc[[]serialx.PortInfo](nil, nil),
		PortOptions:     ui.NewSignalFunc([]string{""}, slices.Equal),
		SelectedPort:    ui.NewSignal(""),
		BaudRate:        ui.NewSignal("115200"),
		ShowSystemPorts: ui.NewSignal(false),
		FirmwareText:    ui.NewSignal("未连接读卡器"),
		Connected:       ui.NewSignal(false),

		CurrentCard:   ui.NewSignal(nfc.CardInfo{}),
		HasCard:       ui.NewSignal(false),
		CardInField:   ui.NewSignal(false),
		LowFreqInfo:   ui.NewSignal(""),
		Watching:      ui.NewSignal(false),
		WatchPaused:   ui.NewSignal(false),
		WatchAutoRead: ui.NewSignal(false),
		WatchCount:    ui.NewSignal(0),

		Busy:       ui.NewSignal(false),
		TaskName:   ui.NewSignal(""),
		Progress:   ui.NewSignal(0.0),
		StatusLine: ui.NewSignal("就绪 · 请连接 PCR532 / PN532 读卡器或载入卡片转储"),
		LogOpen:    ui.NewSignal(false),
		Logs:       ui.NewSignalFunc([]string{}, nil),

		S0ModeIndex:    ui.NewSignal(0),
		S0UIDInput:     ui.NewSignal("3A7F21C4"),
		S0SAKInput:     ui.NewSignal("08"),
		S0ATQAInput:    ui.NewSignal("0400"),
		S0MfgInput:     ui.NewSignal("6263646566676869"),
		S0RawBlock0:    ui.NewSignal(blankDoc.Blocks[0]),
		S0WriteBlock12: ui.NewSignal(false),
		S0WriteTrailer: ui.NewSignal(false),
		S0LockUFUID:    ui.NewSignal(false),
		S0Block1Hex:    ui.NewSignal(strings.Repeat("0", 32)),
		S0Block2Hex:    ui.NewSignal(strings.Repeat("0", 32)),
		S0Block3Hex:    ui.NewSignal("FFFFFFFFFFFFFF078069FFFFFFFFFFFF"),

		Doc:              ui.NewSignalFunc(blankDoc, func(_, _ *nfc.CardDocument) bool { return false }),
		DocRevision:      ui.NewSignal(1),
		CapacityChoice:   ui.NewSignal("auto"),
		SectorFilter:     ui.NewSignal("全部扇区"),
		SelectedBlocks:   ui.NewSet[int](),
		EditingBlock:     ui.NewSignal(0),
		BlockHexInput:    ui.NewSignal(blankDoc.Blocks[0]),
		BlockASCIIInput:  ui.NewSignal(""),
		ValueIntInput:    ui.NewSignal("100"),
		ValueAddrInput:   ui.NewSignal("1"),
		WriteAllowBlock0: ui.NewSignal(false),
		WriteAllowTrail:  ui.NewSignal(false),
		UseGen1aFallback: ui.NewSignal(true),

		KeyBookText:    ui.NewSignal(strings.Join(savedKeys, "\n")),
		SectorKeyCheck: ui.NewSignalFunc[[]string](nil, nil),

		NTAGPassword: ui.NewSignal(""),
		NTAGDump:     ui.NewSignalFunc[*nfc.NTAGDump](nil, nil),
		NTAGRecords:  ui.NewSignalFunc[[]nfc.NDEFParsedRecord](nil, nil),
		NDEFTab:      ui.NewSignal(0),
		NDEFURL:      ui.NewSignal("https://github.com/Sunshow/nfcgear"),
		NDEFText:     ui.NewSignal("Hello from NFCGear!"),
		NDEFLang:     ui.NewSignal("zh"),
		NDEFWiFiSSID: ui.NewSignal("Guest-WiFi"),
		NDEFWiFiPass: ui.NewSignal(""),
		NDEFWiFiOpen: ui.NewSignal(false),
		NDEFPhone:    ui.NewSignal(""),
		NDEFVName:    ui.NewSignal(""),
		NDEFVOrg:     ui.NewSignal(""),
		NDEFVTel:     ui.NewSignal(""),
		NDEFVEmail:   ui.NewSignal(""),
		NDEFAAR:      ui.NewSignal("com.example.app"),

		CompareDocA:    ui.NewSignalFunc(blankDoc, func(_, _ *nfc.CardDocument) bool { return false }),
		CompareDocB:    ui.NewSignalFunc[*nfc.CardDocument](nil, func(_, _ *nfc.CardDocument) bool { return false }),
		CompareNameA:   ui.NewSignal("当前编辑器数据"),
		CompareNameB:   ui.NewSignal("未加载对比文件 B"),
		CompareSummary: ui.NewSignal("加载转储 B 后即可逐块对比差异或安全合并部分转储"),
		CompareDiffs:   ui.NewSignalFunc[[]nfc.BlockDiff](nil, nil),
		DiffState:      &editor.DiffState{Old: bufA, New: bufB, Editable: false},
		DiffLayout:     ui.NewSignal(0),
		Archives:       ui.NewSignalFunc[[]nfc.ArchiveEntry](nil, nil),

		ConfirmOpen: ui.NewSignal(false),
		ConfirmData: ui.NewSignalFunc(ConfirmSpec{}, func(_, _ ConfirmSpec) bool { return false }),
	}

	a.RefreshPorts()
	a.RefreshArchives()
	a.appendLog("NFCGear 已就绪。支持 macOS / Windows / Linux 跨平台 PN532 与 PCR532 读卡器及全模式 0 扇区写入。")
	return a
}

func (a *App) postUI(fn func()) {
	if win := a.Win; win != nil {
		win.Update(fn)
		return
	}
	a.uiMu.Lock()
	defer a.uiMu.Unlock()
	fn()
}

func (a *App) evalUI(cancel *atomic.Bool, fn func()) bool {
	if win := a.Win; win != nil {
		done := make(chan struct{})
		win.Update(func() {
			fn()
			close(done)
		})
		if cancel == nil {
			<-done
			return true
		}
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return true
			case <-t.C:
				if cancel.Load() {
					return false
				}
			}
		}
	}
	a.uiMu.Lock()
	defer a.uiMu.Unlock()
	if cancel != nil && cancel.Load() {
		return false
	}
	fn()
	return true
}

func (a *App) toast(msg string) {
	a.postUI(func() {
		a.StatusLine.Set(msg)
	})
}

func (a *App) appendLog(msg string) {
	stamp := time.Now().Format("15:04:05")
	line := fmt.Sprintf("[%s] %s", stamp, msg)
	a.postUI(func() {
		cur := a.Logs.Peek()
		next := append(append([]string(nil), cur...), line)
		if len(next) > 300 {
			next = next[len(next)-300:]
		}
		a.Logs.Set(next)
		a.StatusLine.Set(msg)
	})
}

// RefreshPorts rescans serial ports and selects the best USB serial device automatically.
func (a *App) RefreshPorts() {
	if os.Getenv("NFCGEAR_DEMO_SCREENSHOT") == "1" {
		demo := serialx.PortInfo{
			Path:  "/dev/cu.usbserial-110",
			Label: "cu.usbserial-110",
			Hint:  "CH340/CH341 USB 读卡器",
			IsUSB: true,
		}
		a.Ports.Set([]serialx.PortInfo{demo})
		a.PortOptions.Set([]string{demo.Path})
		a.SelectedPort.Set(demo.Path)
		return
	}
	ports, err := serialx.ListPorts(a.ShowSystemPorts.Peek())
	if err != nil {
		a.appendLog("扫描串口失败: " + err.Error())
		return
	}
	var opts []string
	for _, p := range ports {
		opts = append(opts, p.Path)
	}
	if len(opts) == 0 {
		opts = []string{""}
	}
	prev := a.SelectedPort.Peek()
	chosen := opts[0]
	if prev != "" && slices.Contains(opts, prev) {
		chosen = prev
	}
	a.Ports.Set(ports)
	a.PortOptions.Set(opts)
	a.SelectedPort.Set(chosen)
}

func (a *App) PortDisplayName(path string) string {
	if path == "" {
		return "未检测到 USB 串口 (点击右侧刷新)"
	}
	for _, p := range a.Ports.Peek() {
		if p.Path == path {
			return p.Display()
		}
	}
	return path
}

func (a *App) RefreshArchives() {
	if os.Getenv("NFCGEAR_DEMO_SCREENSHOT") == "1" {
		a.Archives.Set(nil)
		return
	}
	list, err := nfc.ListArchives()
	if err == nil {
		a.Archives.Set(list)
	}
}

func (a *App) ActiveKeys() []string {
	parsed := nfc.ParseKeyDictionary(a.KeyBookText.Peek())
	return nfc.MergeKeyLists(parsed, nfc.DefaultClassicKeys)
}

func (a *App) CurrentBaud() int {
	b, err := strconv.Atoi(strings.TrimSpace(a.BaudRate.Peek()))
	if err != nil || b <= 0 {
		return 115200
	}
	return b
}

// AskConfirm opens the safety confirmation modal before executing any card-modifying write/format/lock action.
func (a *App) AskConfirm(spec ConfirmSpec) {
	a.ConfirmData.Set(spec)
	a.ConfirmOpen.Set(true)
}

// StopActiveTask signals the active PN532 operation (or continuous watch mode) to abort cleanly.
func (a *App) StopActiveTask() {
	a.taskMu.Lock()
	cancel := a.activeCancel
	watching := a.watchingEnabled
	a.taskMu.Unlock()
	if cancel != nil {
		cancel.Store(true)
		a.appendLog("正在停止当前任务并释放读卡器…")
		return
	}
	if watching {
		a.StopWatch("已停止连续检测读卡模式")
	}
}

// RunHardwareTask connects to the PN532/PCR532 reader on a background goroutine, executes fn, and closes cleanly.
// When continuous watch mode is active, RunHardwareTask automatically preempts (pauses) the watch loop,
// waits for the serial port to release, executes fn exclusively, and resumes watching afterward.
func (a *App) RunHardwareTask(title string, fn func(r *nfc.Reader, progress func(pct float64, msg string)) error) {
	var port string
	var baud int
	a.evalUI(nil, func() {
		port = strings.TrimSpace(a.SelectedPort.Peek())
		if port == "" && a.Opener == nil {
			a.RefreshPorts()
			port = strings.TrimSpace(a.SelectedPort.Peek())
		}
		baud = a.CurrentBaud()
	})
	if port == "" && a.Opener == nil {
		a.appendLog("未检测到可用的 USB 串口读卡器，请插入 PCR532 / PN532 后点击「刷新」")
		return
	}

	a.taskMu.Lock()
	if a.activeCancel != nil {
		a.taskMu.Unlock()
		a.toast("已有读写任务正在执行，请先等待完成或点击停止")
		return
	}
	cancel := &atomic.Bool{}
	a.activeCancel = cancel
	wasWatching := a.watchingEnabled
	watchCancel := a.watchLoopCancel
	watchDone := a.watchLoopDone
	a.taskMu.Unlock()

	if wasWatching && watchCancel != nil {
		watchCancel.Store(true)
	}

	a.evalUI(nil, func() {
		if wasWatching {
			a.WatchPaused.Set(true)
		}
		a.Busy.Set(true)
		a.TaskName.Set(title)
		a.Progress.Set(-1)
	})
	if wasWatching {
		a.appendLog(fmt.Sprintf("连续检测自动让位 → 开始执行：%s (%s @ %d)", title, filepath.Base(port), baud))
	} else {
		a.appendLog(fmt.Sprintf("开始执行：%s (%s @ %d)", title, filepath.Base(port), baud))
	}

	go func() {
		if watchDone != nil {
			<-watchDone
			if a.Opener == nil && !cancel.Load() {
				time.Sleep(35 * time.Millisecond)
			}
		}

		var connectFailed bool
		var lastCard *nfc.CardInfo

		taskErr := func() error {
			if cancel.Load() {
				return nfc.ErrCanceled
			}
			reader, err := nfc.Connect(a.Opener, port, baud, cancel)
			if err != nil {
				connectFailed = true
				a.postUI(func() {
					a.Connected.Set(false)
					a.FirmwareText.Set("连接失败")
				})
				return fmt.Errorf("连接读卡器失败: %w", err)
			}
			defer reader.Close()

			fw := reader.Firmware()
			a.postUI(func() {
				a.Connected.Set(true)
				a.FirmwareText.Set(fw.String())
			})

			progress := func(pct float64, msg string) {
				a.postUI(func() {
					a.Progress.Set(pct)
					if msg != "" {
						a.StatusLine.Set(msg)
					}
				})
			}

			err = fn(reader, progress)
			lastCard = reader.CurrentCard()
			return err
		}()

		if taskErr != nil {
			if connectFailed {
				a.appendLog(taskErr.Error())
			} else {
				a.appendLog(title + "失败: " + taskErr.Error())
			}
		}

		userAborted := cancel.Load() || errors.Is(taskErr, nfc.ErrCanceled)
		a.taskMu.Lock()
		a.activeCancel = nil
		if userAborted || connectFailed {
			a.watchingEnabled = false
		}
		stillWatching := a.watchingEnabled
		a.taskMu.Unlock()

		seedUID := ""
		if lastCard != nil {
			seedUID = lastCard.UID
		}

		a.evalUI(nil, func() {
			a.Busy.Set(false)
			a.TaskName.Set("")
			a.Progress.Set(0)
			if userAborted || connectFailed {
				a.Watching.Set(false)
				a.WatchPaused.Set(false)
				a.CardInField.Set(false)
			} else if stillWatching {
				a.WatchPaused.Set(false)
			}
		})

		if stillWatching {
			a.spawnWatchLoop(seedUID)
		}
	}()
}

// StartWatch enables resident continuous card detection (and optional auto full-read) on the selected reader.
func (a *App) StartWatch() {
	var port string
	a.evalUI(nil, func() {
		port = strings.TrimSpace(a.SelectedPort.Peek())
		if port == "" && a.Opener == nil {
			a.RefreshPorts()
			port = strings.TrimSpace(a.SelectedPort.Peek())
		}
	})
	if port == "" && a.Opener == nil {
		a.appendLog("未检测到可用的 USB 串口读卡器，请插入 PCR532 / PN532 后点击「刷新」")
		return
	}

	a.taskMu.Lock()
	a.watchingEnabled = true
	fgRunning := a.activeCancel != nil
	a.taskMu.Unlock()

	a.evalUI(nil, func() {
		a.Watching.Set(true)
		a.WatchCount.Set(0)
		a.WatchPaused.Set(fgRunning)
	})

	if fgRunning {
		a.appendLog("已开启连续检测模式（将在当前读写任务完成后自动启动寻卡）")
		return
	}
	a.spawnWatchLoop("")
}

// StopWatch disables continuous card detection and releases the reader cleanly in the background.
func (a *App) StopWatch(reason string) {
	a.taskMu.Lock()
	wasWatching := a.watchingEnabled
	a.watchingEnabled = false
	cancel := a.watchLoopCancel
	a.taskMu.Unlock()

	if cancel != nil {
		cancel.Store(true)
	}
	a.evalUI(nil, func() {
		a.Watching.Set(false)
		a.WatchPaused.Set(false)
		a.CardInField.Set(false)
	})
	if wasWatching && reason != "" {
		a.appendLog(reason)
	}
}

// RestartWatchIfActive restarts continuous polling when the user switches serial port or baud rate.
func (a *App) RestartWatchIfActive() {
	a.taskMu.Lock()
	shouldRestart := a.watchingEnabled && a.activeCancel == nil
	a.taskMu.Unlock()
	if !shouldRestart {
		return
	}
	a.spawnWatchLoop("")
}

func (a *App) stopWatchLoopAndWait() {
	a.taskMu.Lock()
	cancel := a.watchLoopCancel
	done := a.watchLoopDone
	a.taskMu.Unlock()
	if cancel != nil {
		cancel.Store(true)
	}
	if done != nil {
		<-done
	}
}

func sleepCancelable(cancel *atomic.Bool, d time.Duration) bool {
	if d <= 0 {
		d = 240 * time.Millisecond
	}
	step := 20 * time.Millisecond
	if d < step {
		step = d
	}
	deadline := time.Now().Add(d)
	for {
		if cancel.Load() {
			return false
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return true
		}
		if rem < step {
			time.Sleep(rem)
		} else {
			time.Sleep(step)
		}
	}
}

func (a *App) applyDetectedCard(card nfc.CardInfo) {
	a.postUI(func() {
		a.CurrentCard.Set(card)
		a.HasCard.Set(true)
		a.CardInField.Set(true)
		for idx, m := range s0Modes {
			if string(m.Mode) == card.Magic.RecommendedMode {
				a.S0ModeIndex.Set(idx)
				break
			}
		}
	})
}

func (a *App) spawnWatchLoop(initialPresentUID string) {
	go func() {
		a.stopWatchLoopAndWait()

		var port string
		var baud int
		a.evalUI(nil, func() {
			port = strings.TrimSpace(a.SelectedPort.Peek())
			baud = a.CurrentBaud()
		})

		a.taskMu.Lock()
		if !a.watchingEnabled || a.activeCancel != nil {
			a.taskMu.Unlock()
			return
		}
		cancel := &atomic.Bool{}
		done := make(chan struct{})
		a.watchLoopCancel = cancel
		a.watchLoopDone = done
		a.taskMu.Unlock()

		defer func() {
			a.taskMu.Lock()
			if a.watchLoopDone == done {
				a.watchLoopCancel = nil
				a.watchLoopDone = nil
			}
			a.taskMu.Unlock()
			close(done)
		}()

		a.runWatchSession(port, baud, initialPresentUID, cancel)
	}()
}

func (a *App) runWatchSession(port string, baud int, initialPresentUID string, cancel *atomic.Bool) {
	if a.Opener == nil && initialPresentUID != "" {
		// Brief settle delay after a foreground task closes the USB-serial device.
		if !sleepCancelable(cancel, 35*time.Millisecond) {
			return
		}
	}
	reader, err := nfc.Connect(a.Opener, port, baud, cancel)
	if err != nil {
		if errors.Is(err, nfc.ErrCanceled) || cancel.Load() {
			return
		}
		a.taskMu.Lock()
		a.watchingEnabled = false
		a.taskMu.Unlock()
		a.postUI(func() {
			a.Connected.Set(false)
			a.FirmwareText.Set("连接失败")
			a.Watching.Set(false)
			a.WatchPaused.Set(false)
			a.CardInField.Set(false)
		})
		a.appendLog("连续检测启动失败: " + err.Error())
		return
	}
	defer reader.Close()

	fw := reader.Firmware()
	var autoReadInit bool
	var activeCard nfc.CardInfo
	if !a.evalUI(cancel, func() {
		a.Connected.Set(true)
		a.FirmwareText.Set(fw.String())
		a.WatchPaused.Set(false)
		autoReadInit = a.WatchAutoRead.Peek()
		if initialPresentUID != "" {
			a.CardInField.Set(true)
			a.StatusLine.Set("连续检测已自动恢复 · 移开当前卡片或放入新卡即可继续识别")
			if a.HasCard.Peek() {
				activeCard = a.CurrentCard.Peek()
			}
		} else {
			a.CardInField.Set(false)
		}
	}) {
		return
	}
	if initialPresentUID == "" {
		modeHint := "快速识卡"
		if autoReadInit {
			modeHint = "放卡自动读整卡/NDEF"
		}
		a.appendLog(fmt.Sprintf("已开启连续检测 (%s · %s @ %d) · 请将卡片放入感应区…", modeHint, filepath.Base(port), baud))
	}

	presentUID := initialPresentUID
	autoReadDoneUID := initialPresentUID
	missCount := 0
	errStreak := 0

	for !cancel.Load() {
		pollInterval := a.WatchPollInterval
		if pollInterval <= 0 {
			pollInterval = 240 * time.Millisecond
		}

		var card nfc.CardInfo
		var perr error
		if presentUID == "" {
			card, perr = reader.PollPassiveCard()
		} else {
			card, perr = reader.SelectCard("")
		}

		if perr != nil {
			if errors.Is(perr, nfc.ErrCanceled) || cancel.Load() {
				return
			}
			if errors.Is(perr, nfc.ErrNoCard) {
				errStreak = 0
				if presentUID != "" {
					missCount++
					if missCount >= 2 {
						removed := presentUID
						presentUID = ""
						autoReadDoneUID = ""
						missCount = 0
						a.postUI(func() {
							a.CardInField.Set(false)
							a.StatusLine.Set(fmt.Sprintf("卡片 %s 已移开 · 正在连续等待下一张卡片…", removed))
						})
					}
				}
				if !sleepCancelable(cancel, pollInterval) {
					return
				}
				continue
			}

			errStreak++
			if errStreak >= 4 {
				a.taskMu.Lock()
				a.watchingEnabled = false
				a.taskMu.Unlock()
				a.postUI(func() {
					a.Connected.Set(false)
					a.FirmwareText.Set("连接已断开")
					a.Watching.Set(false)
					a.WatchPaused.Set(false)
					a.CardInField.Set(false)
				})
				a.appendLog("连续检测已停止（读卡器通信中断）: " + perr.Error())
				return
			}
			if !sleepCancelable(cancel, pollInterval) {
				return
			}
			continue
		}

		errStreak = 0
		missCount = 0

		sameCard := strings.EqualFold(card.UID, presentUID)
		if !sameCard {
			probed, probeErr := reader.ProbeSelectedCard(card)
			if probeErr != nil {
				if errors.Is(probeErr, nfc.ErrCanceled) || cancel.Load() {
					return
				}
				// Card was brushed past the coil too briefly to complete probing; retry next tick.
				if !sleepCancelable(cancel, pollInterval/2) {
					return
				}
				continue
			}
			presentUID = probed.UID
			autoReadDoneUID = ""
			activeCard = probed
			a.applyDetectedCard(probed)
			a.postUI(func() {
				a.WatchCount.Update(func(n int) int { return n + 1 })
			})
			a.appendLog(fmt.Sprintf("连续识卡：UID=%s · %s · %s", probed.UID, probed.Family, probed.Magic.Summary))
		}

		var autoReadNow bool
		if !a.evalUI(cancel, func() {
			autoReadNow = a.WatchAutoRead.Peek()
			if sameCard && !a.CardInField.Peek() {
				a.CardInField.Set(true)
			}
		}) {
			return
		}

		if autoReadNow && !strings.EqualFold(autoReadDoneUID, presentUID) {
			if !a.autoReadInWatch(reader, activeCard, cancel) {
				if cancel.Load() {
					return
				}
				// Card moved mid-read; clear presentUID so placing it steadily retries cleanly.
				presentUID = ""
				autoReadDoneUID = ""
			} else {
				autoReadDoneUID = presentUID
			}
		}

		if !sleepCancelable(cancel, pollInterval) {
			return
		}
	}
}

func (a *App) autoReadInWatch(reader *nfc.Reader, card nfc.CardInfo, cancel *atomic.Bool) bool {
	var reqBlocks int
	var keys []string
	var useGen1a bool
	var ntagPwd string
	if !a.evalUI(cancel, func() {
		if v, err := strconv.Atoi(a.CapacityChoice.Peek()); err == nil && v > 0 {
			reqBlocks = v
		}
		keys = a.ActiveKeys()
		useGen1a = a.UseGen1aFallback.Peek()
		ntagPwd = a.NTAGPassword.Peek()
	}) {
		return false
	}

	watchProgress := func(_ float64, msg string) {
		if msg == "" || cancel.Load() {
			return
		}
		a.postUI(func() {
			a.StatusLine.Set(fmt.Sprintf("连续自动读卡 (%s)：%s", card.UID, msg))
		})
	}

	if card.IsClassic() {
		doc, err := reader.ReadClassic(keys, reqBlocks, useGen1a, watchProgress)
		if err != nil {
			if !errors.Is(err, nfc.ErrCanceled) && !cancel.Load() {
				a.appendLog(fmt.Sprintf("连续自动读卡未完成 (%s，请保持卡片平稳放置): %v", card.UID, err))
			}
			return false
		}
		archPath, _ := nfc.SaveArchiveSnapshot(doc)
		archList, archErr := nfc.ListArchives()
		knownBlk := doc.KnownBlockCount()
		knownKeys, totalKeys := doc.VerifiedKeyCount()
		a.postUI(func() {
			a.CurrentCard.Set(doc.Card)
			a.HasCard.Set(true)
			a.CardInField.Set(true)
			a.LoadDocumentIntoEditor(doc, "连续读取 "+doc.Card.UID)
			if archErr == nil && os.Getenv("NFCGEAR_DEMO_SCREENSHOT") != "1" {
				a.Archives.Set(archList)
			}
		})
		msg := fmt.Sprintf("连续自动读卡完成：UID %s · 成功读取 %d/%d 块 · 已验证密钥 %d/%d", doc.Card.UID, knownBlk, len(doc.Blocks), knownKeys, totalKeys)
		if archPath != "" {
			msg += "（已自动归档备份）"
		}
		a.appendLog(msg)
		return true
	}

	if card.IsNTAG() {
		dump, err := reader.ReadNTAG(0, ntagPwd, watchProgress)
		if err != nil {
			if !errors.Is(err, nfc.ErrCanceled) && !cancel.Load() {
				a.appendLog(fmt.Sprintf("连续自动读 NTAG 未完成 (%s，请保持标签平稳放置): %v", card.UID, err))
			}
			return false
		}
		recs, _ := nfc.ParseNDEFFromType2(dump.UserBytes())
		a.postUI(func() {
			a.CurrentCard.Set(dump.Card)
			a.HasCard.Set(true)
			a.CardInField.Set(true)
			a.NTAGDump.Set(dump)
			a.NTAGRecords.Set(recs)
		})
		a.appendLog(fmt.Sprintf("连续自动读 NTAG 完成：UID %s · %s · 共 %d 页，解析到 %d 条 NDEF 记录",
			dump.Card.UID, fallbackStr(dump.Card.NTAGType, "Type 2"), dump.TotalPages, len(recs)))
		return true
	}

	return true
}

// RecomputeS0FromFields rebuilds S0RawBlock0 whenever UID / SAK / ATQA / Mfg fields are edited.
func (a *App) RecomputeS0FromFields() {
	if a.s0Syncing {
		return
	}
	uid, errU := nfc.ParseHexBytes(a.S0UIDInput.Peek(), 4)
	sak, errS := nfc.ParseHexBytes(a.S0SAKInput.Peek(), 1)
	atqa, errA := nfc.ParseHexBytes(a.S0ATQAInput.Peek(), 2)
	mfg, errM := nfc.ParseHexBytes(a.S0MfgInput.Peek(), 8)
	if errU != nil || errS != nil || errA != nil || errM != nil {
		return
	}
	raw := make([]byte, 16)
	copy(raw[0:4], uid)
	raw[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
	raw[5] = sak[0]
	copy(raw[6:8], atqa)
	copy(raw[8:16], mfg)
	a.s0Syncing = true
	a.S0RawBlock0.Set(nfc.FormatHexUpper(raw))
	a.s0Syncing = false
}

// SyncS0FieldsFromRaw updates UID / SAK / ATQA / Mfg fields when a full 32-hex Block 0 is pasted/edited.
func (a *App) SyncS0FieldsFromRaw(rawHex string) {
	if a.s0Syncing {
		return
	}
	raw, err := nfc.ParseHexBytes(rawHex, 16)
	if err != nil {
		return
	}
	a.s0Syncing = true
	a.S0UIDInput.Set(nfc.FormatHexUpper(raw[0:4]))
	a.S0SAKInput.Set(nfc.FormatHexUpper(raw[5:6]))
	a.S0ATQAInput.Set(nfc.FormatHexUpper(raw[6:8]))
	a.S0MfgInput.Set(nfc.FormatHexUpper(raw[8:16]))
	a.s0Syncing = false
}

// LoadDocumentIntoEditor sets the active document, updates the Block 0 composer, and selects Block 0.
func (a *App) LoadDocumentIntoEditor(doc *nfc.CardDocument, sourceLabel string) {
	if doc == nil {
		return
	}
	a.Doc.Set(doc)
	a.DocRevision.Update(func(n int) int { return n + 1 })
	a.SelectedBlocks.Clear()
	a.EditingBlock.Set(0)
	if len(doc.Blocks) > 0 && doc.Blocks[0] != "" {
		a.BlockHexInput.Set(doc.Blocks[0])
		a.S0RawBlock0.Set(doc.Blocks[0])
		a.SyncS0FieldsFromRaw(doc.Blocks[0])
	}
	if len(doc.Blocks) >= 4 {
		if doc.Blocks[1] != "" {
			a.S0Block1Hex.Set(doc.Blocks[1])
		}
		if doc.Blocks[2] != "" {
			a.S0Block2Hex.Set(doc.Blocks[2])
		}
		if doc.Blocks[3] != "" {
			a.S0Block3Hex.Set(doc.Blocks[3])
		}
	}
	a.CompareDocA.Set(doc.Clone())
	a.CompareNameA.Set("当前编辑器 (" + sourceLabel + ")")
	a.RecomputeDiff()
}

// RecomputeDiff updates the block-by-block comparison and editor.DiffState buffers.
func (a *App) RecomputeDiff() {
	docA := a.CompareDocA.Peek()
	docB := a.CompareDocB.Peek()
	if docA != nil {
		a.DiffState.Old.Set(docA.ToPrettyHexText())
	}
	if docB == nil {
		a.DiffState.New.Set("")
		a.CompareDiffs.Set(nil)
		a.CompareSummary.Set("请选择或导入转储 B 进行逐块对比")
		return
	}
	a.DiffState.New.Set(docB.ToPrettyHexText())
	diffs, summary := nfc.CompareDocuments(docA, docB)
	a.CompareDiffs.Set(diffs)
	a.CompareSummary.Set(summary)
}

// BuildActiveNDEF constructs the NDEF message currently configured in the NDEF Studio tab.
func (a *App) BuildActiveNDEF() ([]byte, string, error) {
	switch a.NDEFTab.Peek() {
	case 0:
		msg, err := nfc.EncodeNDEFURL(a.NDEFURL.Peek())
		return msg, "网址 URL: " + strings.TrimSpace(a.NDEFURL.Peek()), err
	case 1:
		msg, err := nfc.EncodeNDEFText(a.NDEFLang.Peek(), a.NDEFText.Peek())
		return msg, "文本: " + strings.TrimSpace(a.NDEFText.Peek()), err
	case 2:
		msg, err := nfc.EncodeNDEFWiFi(a.NDEFWiFiSSID.Peek(), a.NDEFWiFiPass.Peek(), a.NDEFWiFiOpen.Peek())
		return msg, "Wi-Fi: " + strings.TrimSpace(a.NDEFWiFiSSID.Peek()), err
	case 3:
		msg, err := nfc.EncodeNDEFPhone(a.NDEFPhone.Peek())
		return msg, "电话: " + strings.TrimSpace(a.NDEFPhone.Peek()), err
	case 4:
		msg, err := nfc.EncodeNDEFVCard(a.NDEFVName.Peek(), a.NDEFVOrg.Peek(), a.NDEFVTel.Peek(), a.NDEFVEmail.Peek())
		return msg, "名片: " + strings.TrimSpace(a.NDEFVName.Peek()), err
	case 5:
		msg, err := nfc.EncodeNDEFAndroidApp(a.NDEFAAR.Peek())
		return msg, "Android 应用: " + strings.TrimSpace(a.NDEFAAR.Peek()), err
	default:
		return nil, "", fmt.Errorf("未知的 NDEF 类型")
	}
}

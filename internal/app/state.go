package app

import (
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

	// Active Card State
	CurrentCard *ui.Signal[nfc.CardInfo]
	HasCard     *ui.Signal[bool]
	LowFreqInfo *ui.Signal[string]

	// Task & Log Console State
	taskMu       sync.Mutex
	activeCancel *atomic.Bool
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

		CurrentCard: ui.NewSignal(nfc.CardInfo{}),
		HasCard:     ui.NewSignal(false),
		LowFreqInfo: ui.NewSignal(""),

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
	if a.Win != nil {
		a.Win.Update(fn)
		return
	}
	fn()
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

// StopActiveTask signals the active PN532 operation to abort cleanly.
func (a *App) StopActiveTask() {
	a.taskMu.Lock()
	cancel := a.activeCancel
	a.taskMu.Unlock()
	if cancel != nil {
		cancel.Store(true)
		a.appendLog("正在停止当前任务并释放读卡器…")
	}
}

// RunHardwareTask connects to the PN532/PCR532 reader on a background goroutine, executes fn, and closes cleanly.
func (a *App) RunHardwareTask(title string, fn func(r *nfc.Reader, progress func(pct float64, msg string)) error) {
	if a.Busy.Peek() {
		a.toast("已有任务正在执行，请先等待完成或点击停止")
		return
	}
	port := strings.TrimSpace(a.SelectedPort.Peek())
	if port == "" && a.Opener == nil {
		a.RefreshPorts()
		port = strings.TrimSpace(a.SelectedPort.Peek())
		if port == "" {
			a.appendLog("未检测到可用的 USB 串口读卡器，请插入 PCR532 / PN532 后点击「刷新」")
			return
		}
	}
	baud := a.CurrentBaud()
	cancel := &atomic.Bool{}

	a.taskMu.Lock()
	a.activeCancel = cancel
	a.taskMu.Unlock()

	a.Busy.Set(true)
	a.TaskName.Set(title)
	a.Progress.Set(-1)
	a.appendLog(fmt.Sprintf("开始执行：%s (%s @ %d)", title, filepath.Base(port), baud))

	go func() {
		defer func() {
			a.taskMu.Lock()
			a.activeCancel = nil
			a.taskMu.Unlock()
			a.postUI(func() {
				a.Busy.Set(false)
				a.TaskName.Set("")
				a.Progress.Set(0)
			})
		}()

		reader, err := nfc.Connect(a.Opener, port, baud, cancel)
		if err != nil {
			a.postUI(func() {
				a.Connected.Set(false)
				a.FirmwareText.Set("连接失败")
			})
			a.appendLog("连接读卡器失败: " + err.Error())
			return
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

		if err := fn(reader, progress); err != nil {
			a.appendLog(title + "失败: " + err.Error())
			return
		}
	}()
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

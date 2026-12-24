package app

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

const (
	titleBarHeight = 52
	sidebarWidth   = 226
)

// Adaptive semantic colors across light & dark themes.
var (
	colUIDBg      = s.LightDark(s.Hex("#dbeafe"), s.Hex("#1e3a8a"))
	colUIDFg      = s.LightDark(s.Hex("#1d4ed8"), s.Hex("#93c5fd"))
	colBCCOkBg    = s.LightDark(s.Hex("#dcfce7"), s.Hex("#14532d"))
	colBCCOkFg    = s.LightDark(s.Hex("#15803d"), s.Hex("#86efac"))
	colWarnBg     = s.LightDark(s.Hex("#fef3c7"), s.Hex("#78350f"))
	colWarnFg     = s.LightDark(s.Hex("#b45309"), s.Hex("#fcd34d"))
	colDangerBg   = s.LightDark(s.Hex("#fee2e2"), s.Hex("#7f1d1d"))
	colDangerFg   = s.LightDark(s.Hex("#b91c1c"), s.Hex("#fca5a5"))
	colKeyABg     = s.LightDark(s.Hex("#ede9fe"), s.Hex("#3b0764"))
	colKeyAFg     = s.LightDark(s.Hex("#6d28d9"), s.Hex("#d8b4fe"))
	colACLFg      = s.LightDark(s.Hex("#0369a1"), s.Hex("#7dd3fc"))
	colACLBg      = s.LightDark(s.Hex("#e0f2fe"), s.Hex("#0c4a6e"))
	colKeyBBg     = s.LightDark(s.Hex("#fce7f3"), s.Hex("#500724"))
	colKeyBFg     = s.LightDark(s.Hex("#be185d"), s.Hex("#f9a8d4"))
	colHeroBg     = s.LightDark(s.Hex("#f8fafc"), s.Hex("#1e2028"))
	colHeroBorder = s.LightDark(s.Hex("#cbd5e1"), s.Hex("#333846"))
	colSubtleBg   = s.LightDark(s.Hex("#f4f5f8"), s.Hex("#20222a"))
	colSidebarBg  = s.LightDark(s.RGBA(243, 244, 248, 0.92), s.RGBA(22, 23, 29, 0.92))
)

// Shared layout & card styles.
var (
	rootRowStyle = s.Of(s.Direction(s.Horizontal), s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Stretch))
	mainColStyle = s.Of(s.Grow(1), s.MinWidth(0), s.Height(s.Fill), s.Background(s.Palette.Background))

	pageScrollStyle = s.Of(s.Grow(1), s.Padding(18, 24, 24), s.Gap(16))

	cardStyle = s.Of(
		s.Padding(16, 18),
		s.Gap(12),
		s.Radius(12),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Shadow(s.BoxShadow{Y: 1, Blur: 4, Color: s.RGBA(0, 0, 0, 0.05)}),
	)

	heroCardStyle = s.Of(
		s.Padding(18, 20),
		s.Gap(14),
		s.Radius(14),
		s.Background(colHeroBg),
		s.BorderWidth(1),
		s.BorderColor(colHeroBorder),
	)

	subtleBoxStyle = s.Of(
		s.Padding(12, 14),
		s.Gap(8),
		s.Radius(10),
		s.Background(colSubtleBg),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	)

	sectionTitleStyle = s.Of(s.FontSize(15), s.FontWeight(s.Bold))
	pageHeadingStyle  = s.Of(s.FontSize(20), s.FontWeight(s.Bold))
	mutedTextStyle    = s.Of(s.FontSize(12.5), s.TextColor(s.Palette.TextMuted))
	tinyMutedStyle    = s.Of(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
	monoStyle         = s.Of(s.Font("monospace"), s.FontSize(12.5))
	monoBoldStyle     = s.Of(s.Font("monospace"), s.FontSize(13), s.FontWeight(s.Bold))

	rowCenter = s.Of(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8))
	rowWrap   = s.Of(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8), s.Wrap(true))
	twoColGrid = s.Of(s.Columns(s.Repeat(2, s.Fr(1))), s.Gap(14), s.Align(s.Start))

	dangerBtnStyle = s.Of(
		s.Background(colDangerBg),
		s.TextColor(colDangerFg),
		s.BorderColor(colDangerFg.Alpha(0.35)),
	)

	watchActiveBtnStyle = s.Of(
		s.Background(colBCCOkBg),
		s.TextColor(colBCCOkFg),
		s.BorderColor(colBCCOkFg.Alpha(0.4)),
	)
)

func sectionCard(title, subtitle string, body func()) ui.Element {
	return ui.Column().BaseStyle(cardStyle).Children(func() {
		if title != "" {
			ui.Column().Style(s.Gap(2)).Children(func() {
				ui.Text(title).Style(sectionTitleStyle)
				if subtitle != "" {
					ui.Text(subtitle).Style(mutedTextStyle)
				}
			})
		}
		body()
	})
}

func statusPill(label any, bg, fg s.Color) ui.Element {
	st := s.Of(
		s.Direction(s.Horizontal),
		s.Align(s.Center),
		s.Padding(3, 9),
		s.Radius(999),
		s.Background(bg),
		s.TextColor(fg),
		s.FontSize(11.5),
		s.FontWeight(s.Semibold),
		s.NoShrink(true),
	)
	return ui.Row().Style(st).Children(func() {
		switch v := label.(type) {
		case string:
			ui.Text(v).Style(s.SingleLine(true))
		case func() string:
			ui.Text(v).Style(s.SingleLine(true))
		case *ui.Signal[string]:
			ui.Text(v).Style(s.SingleLine(true))
		}
	})
}

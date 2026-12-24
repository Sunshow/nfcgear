package app

import "github.com/egoist/mygo/ui"

func parseIcon(paths string) *ui.SVG {
	return ui.MustParseSVG([]byte(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">` +
			paths + `</svg>`,
	))
}

var (
	iconScan    = parseIcon(`<rect x="3" y="5" width="14" height="14" rx="3"/><path d="M7 10h6M7 14h4"/><path d="M19 8a6 6 0 0 1 0 8"/><path d="M21.5 5.5a9.5 9.5 0 0 1 0 13"/>`)
	iconSector0 = parseIcon(`<path d="M12 2.5 4.5 6v5.5c0 5 3.2 8.7 7.5 10 4.3-1.3 7.5-5 7.5-10V6z"/><circle cx="12" cy="11.5" r="2.8"/><path d="M12 6.5v2.2M12 14.3v2.2"/>`)
	iconGrid    = parseIcon(`<rect x="3" y="3" width="18" height="18" rx="2.5"/><path d="M3 9h18M3 15h18M9 3v18"/>`)
	iconKey     = parseIcon(`<circle cx="8" cy="15" r="4.2"/><path d="m11 12 8.5-8.5M16 6l2.5 2.5M18.5 3.5 21 6"/>`)
	iconNtag    = parseIcon(`<rect x="6" y="2.5" width="12" height="19" rx="2.5"/><path d="M10 18.5h4"/><path d="M9.5 8.5a4 4 0 0 1 5 0"/><path d="M11 11a1.8 1.8 0 0 1 2 0"/>`)
	iconCompare = parseIcon(`<path d="M9 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h4"/><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="M12 2v20"/>`)
	iconRefresh = parseIcon(`<path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v6h-6"/>`)
	iconLock    = parseIcon(`<rect x="4.5" y="11" width="15" height="10" rx="2.2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>`)
	iconSparkle = parseIcon(`<path d="m12 3 1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="m19 16 .9 2.1L22 19l-2.1.9L19 22l-.9-2.1L16 19l2.1-.9z"/>`)
	iconCommand = parseIcon(`<path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z"/>`)
	iconLog     = parseIcon(`<rect x="3" y="4" width="18" height="16" rx="2.2"/><path d="m7.5 9.5 3 2.5-3 2.5M12.5 14.5h4"/>`)

	brandBadgeSVG = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
	<defs>
		<linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
			<stop offset="0" stop-color="#1d4ed8"/>
			<stop offset="1" stop-color="#0ea5e9"/>
		</linearGradient>
	</defs>
	<rect width="64" height="64" rx="15" fill="url(#g)"/>
	<rect x="13" y="18" width="17" height="28" rx="5" fill="none" stroke="#ffffff" stroke-width="3.2"/>
	<circle cx="21.5" cy="32" r="4" fill="#fbbf24"/>
	<path d="M36 23a13 13 0 0 1 0 18" fill="none" stroke="#ffffff" stroke-width="3.4" stroke-linecap="round"/>
	<path d="M43 17.5a21 21 0 0 1 0 29" fill="none" stroke="#ffffff" stroke-width="3.4" stroke-linecap="round"/>
</svg>`))
)

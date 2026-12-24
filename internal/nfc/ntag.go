package nfc

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// NTAGDump holds the pages read from an NTAG21x / MIFARE Ultralight Type 2 tag.
type NTAGDump struct {
	Card       CardInfo `json:"card"`
	TotalPages int      `json:"totalPages"`
	UserStart  int      `json:"userStart"`
	UserEnd    int      `json:"userEnd"` // inclusive last user page
	Data       []byte   `json:"data"`    // TotalPages * 4 bytes
}

// PageHex returns the 8-char uppercase hex of a single 4-byte page.
func (d *NTAGDump) PageHex(page int) string {
	if d == nil || page < 0 || (page+1)*4 > len(d.Data) {
		return ""
	}
	return FormatHexUpper(d.Data[page*4 : (page+1)*4])
}

// UserBytes returns a copy of user memory pages (pages 4..=UserEnd).
func (d *NTAGDump) UserBytes() []byte {
	if d == nil || d.UserStart < 0 || d.UserEnd < d.UserStart {
		return nil
	}
	start := d.UserStart * 4
	end := min((d.UserEnd+1)*4, len(d.Data))
	if start >= end {
		return nil
	}
	return append([]byte(nil), d.Data[start:end]...)
}

// ProbeNTAGVersion executes GET_VERSION (0x60) to identify NTAG213 / NTAG215 / NTAG216 geometry.
func (r *Reader) ProbeNTAGVersion() (model string, userPages int, totalPages int, err error) {
	v, err := r.Exchange([]byte{0x60})
	if err != nil {
		return "MIFARE Ultralight / 兼容 Type 2", 12, 16, err
	}
	if len(v) < 8 || v[1] != 0x04 || v[2] != 0x04 {
		return "Type 2 兼容标签", 12, 16, fmt.Errorf("非标准 NXP NTAG21x 版本响应: %s", FormatHexSpaced(v))
	}
	switch v[6] {
	case 0x0F:
		return "NTAG213 (144 B 用户区)", 36, 45, nil // pages 0..44, user 4..39
	case 0x11:
		return "NTAG215 (504 B 用户区)", 126, 135, nil // pages 0..134, user 4..129
	case 0x13:
		return "NTAG216 (888 B 用户区)", 222, 231, nil // pages 0..230, user 4..225
	default:
		return fmt.Sprintf("NTAG21x (容量码 0x%02X)", v[6]), 36, 45, nil
	}
}

func (r *Reader) authNTAGPassword(passwordHex string) error {
	passwordHex = strings.TrimSpace(passwordHex)
	if passwordHex == "" {
		return nil
	}
	pwd, err := ParseHexBytes(passwordHex, 4)
	if err != nil {
		return fmt.Errorf("NTAG PWD 必须为 4 字节 (8 位 HEX): %w", err)
	}
	req := append([]byte{0x1B}, pwd...)
	pack, err := r.Exchange(req)
	if err != nil {
		return fmt.Errorf("NTAG PWD_AUTH 密码校验失败: %w", err)
	}
	if len(pack) != 2 {
		return fmt.Errorf("NTAG PACK 响应异常: %s", FormatHexSpaced(pack))
	}
	return nil
}

// ReadNTAG reads pages from an NTAG21x / Ultralight tag (auto-detecting page count when requestedPages <= 0).
func (r *Reader) ReadNTAG(requestedPages int, passwordHex string, progress func(pct float64, msg string)) (*NTAGDump, error) {
	card, err := r.SelectCard("")
	if err != nil {
		return nil, err
	}
	if !card.IsNTAG() {
		return nil, fmt.Errorf("当前卡片不是 NTAG / Ultralight 类型 (SAK=%s)", card.SAK)
	}
	if err := r.authNTAGPassword(passwordHex); err != nil {
		return nil, err
	}

	model, userPages, totalPages, verr := r.ProbeNTAGVersion()
	if verr == nil {
		card.NTAGType = model
		card.NTAGUserPages = userPages
		card.NTAGTotalPages = totalPages
	} else {
		totalPages = 16
		userPages = 12
	}
	if requestedPages > 0 {
		totalPages = requestedPages
	}
	if totalPages < 4 || totalPages > 256 {
		return nil, fmt.Errorf("NTAG 页数超出支持范围 (4..256): %d", totalPages)
	}

	var data []byte
	for p := 0; p < totalPages; p += 4 {
		if err := r.CheckCancel(); err != nil {
			return nil, err
		}
		chunk, rerr := r.ReadBlock(p)
		if rerr != nil {
			return nil, fmt.Errorf("读取 NTAG 页 %d 失败: %w", p, rerr)
		}
		data = append(data, chunk...)
		if progress != nil {
			done := min(p+4, totalPages)
			progress(float64(done)/float64(totalPages), fmt.Sprintf("已读取 NTAG 页 %d/%d", done, totalPages))
		}
	}
	data = data[:totalPages*4]
	userEnd := min(3+userPages, totalPages-1)
	return &NTAGDump{
		Card:       card,
		TotalPages: totalPages,
		UserStart:  4,
		UserEnd:    userEnd,
		Data:       data,
	}, nil
}

// WriteNTAG writes user payload bytes starting at startPage (>= 4) on an NTAG213/215/216 tag with read-back verification.
func (r *Reader) WriteNTAG(startPage int, payload []byte, expectedUID string, passwordHex string, progress func(pct float64, msg string)) (int, error) {
	if len(payload) == 0 {
		return 0, errors.New("待写入 NTAG 数据为空")
	}
	if startPage < 4 {
		return 0, errors.New("常规 NTAG 写入起始页必须 >= 4（修改页 0..2 UID 请使用 0 扇区/UID 专写功能）")
	}
	card, err := r.SelectCard(expectedUID)
	if err != nil {
		return 0, err
	}
	if !card.IsNTAG() {
		return 0, fmt.Errorf("目标卡片不是 NTAG / Ultralight (SAK=%s)", card.SAK)
	}
	if err := r.authNTAGPassword(passwordHex); err != nil {
		return 0, err
	}

	_, userPages, _, verr := r.ProbeNTAGVersion()
	lastUserPage := 39
	if verr == nil && userPages > 0 {
		lastUserPage = 4 + userPages - 1
	}

	numPages := (len(payload) + 3) / 4
	if startPage+numPages-1 > lastUserPage {
		return 0, fmt.Errorf("写入范围 (页 %d..%d) 超出标签用户区上限 (最大页 %d)", startPage, startPage+numPages-1, lastUserPage)
	}

	for i := range numPages {
		if err := r.CheckCancel(); err != nil {
			return i, err
		}
		page := startPage + i
		var word [4]byte
		off := i * 4
		copy(word[:], payload[off:min(off+4, len(payload))])

		cmd := []byte{0xA2, byte(page), word[0], word[1], word[2], word[3]}
		if _, err := r.Exchange(cmd); err != nil {
			return i, fmt.Errorf("写入 NTAG 页 %d 失败: %w", page, err)
		}
		rb, err := r.ReadBlock(page)
		if err != nil || !bytes.Equal(rb[:4], word[:]) {
			return i, fmt.Errorf("NTAG 页 %d 回读验证不符", page)
		}
		if progress != nil {
			progress(float64(i+1)/float64(numPages), fmt.Sprintf("页 %03d 写入并校验通过 (%d/%d)", page, i+1, numPages))
		}
	}
	return numPages, nil
}

package nfc

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ArchiveEntry describes a locally archived card snapshot in the user's NFCGear data directory.
type ArchiveEntry struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	UID       string `json:"uid"`
	Family    string `json:"family"`
	UpdatedAt string `json:"updatedAt"`
	SizeBytes int64  `json:"sizeBytes"`
}

// AppDataDir returns the cross-platform per-user NFCGear configuration & archive directory.
func AppDataDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("NFCGEAR_DATA_DIR")); custom != "" {
		if err := os.MkdirAll(custom, 0o755); err != nil {
			return "", err
		}
		return custom, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "NFCGear")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

// SaveArchiveSnapshot saves a read card document into <AppDataDir>/archives/<UID>_<timestamp>.json.
func SaveArchiveSnapshot(doc *CardDocument) (string, error) {
	if doc == nil {
		return "", fmt.Errorf("空文档无需归档")
	}
	base, err := AppDataDir()
	if err != nil {
		return "", err
	}
	archDir := filepath.Join(base, "archives")
	if err := os.MkdirAll(archDir, 0o755); err != nil {
		return "", err
	}
	uid := doc.Card.UID
	if uid == "" {
		uid = "UNKNOWN"
	}
	name := fmt.Sprintf("%s_%s.json", uid, time.Now().Format("20060102_150405"))
	fullPath := filepath.Join(archDir, name)
	raw, err := doc.ExportBytes(".json")
	if err != nil {
		return "", err
	}
	if err := SaveAtomic(fullPath, raw); err != nil {
		return "", err
	}
	return fullPath, nil
}

// ListArchives lists saved snapshots from newest to oldest.
func ListArchives() ([]ArchiveEntry, error) {
	base, err := AppDataDir()
	if err != nil {
		return nil, err
	}
	archDir := filepath.Join(base, "archives")
	entries, err := os.ReadDir(archDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var list []ArchiveEntry
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".json" && ext != ".mfd" && ext != ".bin" && ext != ".dump" && ext != ".mct" && ext != ".eml" {
			continue
		}
		p := filepath.Join(archDir, e.Name())
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		item := ArchiveEntry{
			Name:      e.Name(),
			Path:      p,
			UpdatedAt: info.ModTime().Format("2006-01-02 15:04:05"),
			SizeBytes: info.Size(),
		}
		if parts := strings.SplitN(strings.TrimSuffix(e.Name(), ext), "_", 2); len(parts) > 0 {
			item.UID = parts[0]
		}
		if doc, derr := LoadDocumentFile(p); derr == nil {
			if doc.Card.UID != "" {
				item.UID = doc.Card.UID
			}
			item.Family = string(doc.Card.Family)
		}
		list = append(list, item)
	}
	slices.SortFunc(list, func(a, b ArchiveEntry) int {
		return strings.Compare(b.UpdatedAt, a.UpdatedAt)
	})
	return list, nil
}

// LoadSavedUserKeys reads user_keys.dic from AppDataDir, returning DefaultClassicKeys if not created yet.
func LoadSavedUserKeys() []string {
	base, err := AppDataDir()
	if err != nil {
		return append([]string(nil), DefaultClassicKeys...)
	}
	p := filepath.Join(base, "user_keys.dic")
	keys, err := LoadKeyDictionaryFile(p)
	if err != nil || len(keys) == 0 {
		return append([]string(nil), DefaultClassicKeys...)
	}
	return MergeKeyLists(keys, DefaultClassicKeys)
}

// SaveUserKeys persists the user's custom key list to AppDataDir/user_keys.dic.
func SaveUserKeys(keys []string) error {
	base, err := AppDataDir()
	if err != nil {
		return err
	}
	merged := MergeKeyLists(keys)
	content := "# NFCGear 常用密钥本（每行一个 12 位 HEX 密钥）\n" + strings.Join(merged, "\n") + "\n"
	return SaveAtomic(filepath.Join(base, "user_keys.dic"), []byte(content))
}

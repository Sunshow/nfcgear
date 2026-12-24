package nfc

import (
	"bufio"
	"bytes"
	"os"
	"strings"
)

// DefaultClassicKeys holds only standard public MIFARE Classic / NFC Forum MAD / NXP specification
// default keys. Users can import custom .dic / .txt key lists locally via the Key Book UI.
var DefaultClassicKeys = []string{
	"FFFFFFFFFFFF", // NXP factory transport default
	"000000000000", // Blank zero key
	"A0A1A2A3A4A5", // NFC Forum / MIFARE Application Directory (MAD) Key A
	"D3F7D3F7D3F7", // NFC Forum NDEF public sector Key A
	"B0B1B2B3B4B5", // Common MAD Key B default
	"AABBCCDDEEFF", // Standard test key
	"1A982C7E459A", // Public test vector key
	"4D3A99C351DD", // Public test vector key
	"714C5C886E97", // Public test vector key
	"587EE5F9350F", // Public test vector key
	"A0478CC39091", // Public test vector key
	"533CB6C723F6", // Public test vector key
	"8FD0A4F256E9", // Public test vector key
}

// ParseKeyDictionary extracts unique valid 12-hex-char keys from multiline text, ignoring comments.
func ParseKeyDictionary(text string) []string {
	scanner := bufio.NewScanner(strings.NewReader(text))
	seen := make(map[string]bool, 128)
	var keys []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if idx := strings.IndexAny(line, "#/;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		cleaned := CleanHex(line)
		if len(cleaned) != 12 {
			continue
		}
		if _, err := ParseHexBytes(cleaned, 6); err == nil && !seen[cleaned] {
			seen[cleaned] = true
			keys = append(keys, cleaned)
		}
	}
	return keys
}

// LoadKeyDictionaryFile loads a .dic / .txt dictionary file and deduplicates valid 6-byte keys.
func LoadKeyDictionaryFile(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	return ParseKeyDictionary(string(raw)), nil
}

// MergeKeyLists merges multiple slices of keys preserving order and removing duplicates.
func MergeKeyLists(lists ...[]string) []string {
	seen := make(map[string]bool, 128)
	var out []string
	for _, list := range lists {
		for _, k := range list {
			ck := CleanHex(k)
			if len(ck) == 12 && !seen[ck] {
				if _, err := ParseHexBytes(ck, 6); err == nil {
					seen[ck] = true
					out = append(out, ck)
				}
			}
		}
	}
	return out
}

package walk

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// utf16Order tells UTF-16 text without a byte order mark by its zero bytes: every second byte of ASCII text; nil for
// other content, binary files too
func utf16Order(content []byte) binary.ByteOrder {
	head := content[:min(len(content), 512)&^1]
	if len(head) < 16 {
		return nil
	}
	even, odd := 0, 0
	for i := 0; i < len(head); i += 2 {
		if head[i] == 0 {
			even++
		}
		if head[i+1] == 0 {
			odd++
		}
	}
	switch n := len(head) / 2; {
	case even == 0 && odd*10 >= n*9:
		return binary.LittleEndian
	case odd == 0 && even*10 >= n*9:
		return binary.BigEndian
	}
	return nil
}

// Decode drops a UTF-8 byte order mark and turns UTF-16 text with a byte order mark into UTF-8.
func Decode(content []byte) []byte {
	if bytes.HasPrefix(content, utf8BOM) {
		return content[len(utf8BOM):]
	}
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(content, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(content, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		if order = utf16Order(content); order == nil {
			return content
		}
		content = append([]byte{0, 0}, content...)
	}
	body := content[2:]
	units := make([]uint16, len(body)/2)
	for i := range units {
		units[i] = order.Uint16(body[2*i:])
	}
	return []byte(string(utf16.Decode(units)))
}

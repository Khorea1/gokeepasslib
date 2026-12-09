package gokeepasslib

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func innerField(id byte, length uint32, data ...byte) []byte {
	field := make([]byte, 5, 5+len(data))
	field[0] = id
	binary.LittleEndian.PutUint32(field[1:], length)
	return append(field, data...)
}

func TestInnerHeaderRejectsMalformedFields(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"missing type", nil},
		{"truncated length", []byte{InnerHeaderIRSKey, 1, 0}},
		{"negative length", innerField(InnerHeaderIRSKey, 0xffffffff)},
		{"oversized field", innerField(InnerHeaderIRSKey, 0x7fffffff)},
		{"truncated field", innerField(InnerHeaderIRSKey, 2, 1)},
		{"short stream ID", innerField(InnerHeaderIRSID, 3, 1, 2, 3)},
		{"long stream ID", innerField(InnerHeaderIRSID, 5, 1, 2, 3, 4, 5)},
		{"empty binary", innerField(InnerHeaderBinary, 0)},
		{"nonempty terminator", innerField(InnerHeaderTerminator, 1, 0)},
		{"missing terminator", innerField(InnerHeaderIRSKey, 1, 42)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, reader := range []io.Reader{bytes.NewReader(tc.data), struct{ io.Reader }{bytes.NewReader(tc.data)}} {
				var header InnerHeader
				if err := header.readFrom(reader); err == nil {
					t.Fatal("expected malformed inner header to fail")
				}
			}
		})
	}
}

func TestInnerHeaderPreservesBinariesAndFollowingData(t *testing.T) {
	var data []byte
	data = append(data, innerField(InnerHeaderIRSID, 4, 2, 0, 0, 0)...)
	data = append(data, innerField(InnerHeaderIRSKey, 2, 7, 8)...)
	data = append(data, innerField(InnerHeaderBinary, 4, 1, 10, 11, 12)...)
	data = append(data, innerField(InnerHeaderBinary, 1, 0)...)
	data = append(data, innerField(InnerHeaderTerminator, 0)...)
	data = append(data, 'x')
	r := bytes.NewReader(data)
	var header InnerHeader
	if err := header.readFrom(r); err != nil {
		t.Fatal(err)
	}
	if header.InnerRandomStreamID != 2 || !bytes.Equal(header.InnerRandomStreamKey, []byte{7, 8}) {
		t.Fatal("stream settings were not preserved")
	}
	if len(header.Binaries) != 2 || header.Binaries[0].ID != 0 || header.Binaries[0].MemoryProtection != 1 || !bytes.Equal(header.Binaries[0].Content, []byte{10, 11, 12}) || header.Binaries[1].ID != 1 || header.Binaries[1].MemoryProtection != 0 || len(header.Binaries[1].Content) != 0 {
		t.Fatalf("unexpected binaries: %+v", header.Binaries)
	}
	if b, err := r.ReadByte(); err != nil || b != 'x' {
		t.Fatalf("following data = %q, %v", b, err)
	}
}

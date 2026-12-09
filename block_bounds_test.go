package gokeepasslib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestDecomposeContentBlocks4Bounds(t *testing.T) {
	masterSeed := []byte("master seed")
	transformedKey := []byte("transformed key")
	builder := NewBlockHMACBuilder(masterSeed, transformedKey)
	block := func(index uint64, data []byte) []byte {
		length := uint32(len(data))
		result := append([]byte(nil), builder.BuildHMAC(index, length, data)...)
		result = binary.LittleEndian.AppendUint32(result, length)
		return append(result, data...)
	}
	first := block(0, []byte("first"))
	second := block(1, []byte("second"))
	terminator := block(2, nil)
	valid := append(append(append([]byte(nil), first...), second...), terminator...)

	t.Run("authenticated blocks", func(t *testing.T) {
		got, err := decomposeContentBlocks4(bytes.NewReader(valid), masterSeed, transformedKey)
		if err != nil || string(got) != "firstsecond" {
			t.Fatalf("got %q, error %v", got, err)
		}
	})

	huge := make([]byte, 36)
	binary.LittleEndian.PutUint32(huge[32:], ^uint32(0))
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short HMAC", first[:31]},
		{"short length", first[:35]},
		{"short payload", first[:len(first)-1]},
		{"huge payload", huge},
		{"missing terminator", first},
		{"short subsequent header", valid[:len(first)+len(second)+35]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decomposeContentBlocks4(bytes.NewReader(tc.data), masterSeed, transformedKey)
			if !errors.Is(err, io.ErrUnexpectedEOF) || got != nil {
				t.Fatalf("got %q, error %v; want unexpected EOF and no data", got, err)
			}
		})
	}

	for _, tc := range []struct {
		name string
		pos  int
	}{
		{"payload", 36},
		{"terminator", len(first) + len(second)},
	} {
		t.Run("invalid "+tc.name+" HMAC", func(t *testing.T) {
			input := append([]byte(nil), valid...)
			input[tc.pos] ^= 1
			got, err := decomposeContentBlocks4(bytes.NewReader(input), masterSeed, transformedKey)
			if !errors.Is(err, errHMACVerificationFailed) || got != nil {
				t.Fatalf("got %q, error %v; want HMAC failure and no data", got, err)
			}
		})
	}
}

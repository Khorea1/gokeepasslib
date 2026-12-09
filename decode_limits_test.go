package gokeepasslib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

func TestLimitedHeaders(t *testing.T) {
	limits := DecodeLimits{MaxHeaderBytes: 4096, MaxAESRounds: 10, MaxArgonMemoryBytes: 65536, MaxArgonIterations: 2, MaxArgonParallelism: 2}
	for _, v4 := range []bool{false, true} {
		h := NewKDBX3Header()
		if v4 {
			h = NewKDBX4Header()
			h.FileHeaders.KdfParameters.Memory = 32768
		} else {
			h.FileHeaders.TransformRounds = 10
		}
		var b bytes.Buffer
		if err := h.writeTo(&b); err != nil {
			t.Fatal(err)
		}
		original := append([]byte(nil), b.Bytes()...)
		var parsed DBHeader
		if err := parsed.readLimited(bytes.NewReader(original), &limits); err != nil {
			t.Fatalf("v4=%v: %v", v4, err)
		}
		if !bytes.Equal(parsed.RawData, original) {
			t.Fatal("header bytes changed")
		}
		tight := limits
		tight.MaxHeaderBytes = uint64(len(original) - 1)
		if err := parsed.readLimited(bytes.NewReader(original), &tight); !errors.Is(err, ErrKDFLimitExceeded) {
			t.Fatalf("header limit: %v", err)
		}
		tight.MaxHeaderBytes = uint64(len(original))
		if err := parsed.readLimited(bytes.NewReader(original), &tight); err != nil {
			t.Fatalf("exact limit: %v", err)
		}
		if v4 {
			tight.MaxArgonMemoryBytes = 32767
		} else {
			tight.MaxAESRounds = 9
		}
		if err := parsed.readLimited(bytes.NewReader(original), &tight); !errors.Is(err, ErrKDFLimitExceeded) {
			t.Fatalf("KDF limit: %v", err)
		}
	}
}

func TestLimitedMaliciousHeaders(t *testing.T) {
	limits := DecodeLimits{MaxHeaderBytes: 1024, MaxAESRounds: 10, MaxArgonMemoryBytes: 65536, MaxArgonIterations: 2, MaxArgonParallelism: 2}
	var signature bytes.Buffer
	binary.Write(&signature, binary.LittleEndian, DefaultKDBX4Sig)
	huge := append(append([]byte(nil), signature.Bytes()...), 11, 255, 255, 255, 255)
	var h DBHeader
	if err := h.readLimited(bytes.NewReader(huge), &limits); !errors.Is(err, ErrKDFLimitExceeded) {
		t.Fatalf("huge field: %v", err)
	}
	for _, data := range [][]byte{
		{0, 1, variantDictionaryTypeBinary, 255, 255, 255, 255},
		{0, 1, variantDictionaryTypeBinary, 1, 0, 0, 0, 'S', 255, 255, 255, 127},
		{0, 2, 0},
	} {
		if err := validateDictionary(data, true); err == nil {
			t.Fatalf("accepted malformed dictionary %x", data)
		}
	}
}

func TestLimitedKDFParameters(t *testing.T) {
	limits := DecodeLimits{MaxAESRounds: 10, MaxArgonMemoryBytes: 65536, MaxArgonIterations: 2, MaxArgonParallelism: 2}
	k := NewKDBX4FileHeaders().KdfParameters
	k.Memory = 32768
	k.updateRawData()
	if err := validateKDF(k, &limits); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*KdfParameters)
	}{
		{"version", func(k *KdfParameters) { k.Version = 16 }},
		{"secret", func(k *KdfParameters) { k.SecretKey = []byte{1} }},
		{"unknown", func(k *KdfParameters) { k.UUID = make([]byte, 16) }},
		{"memory truncation", func(k *KdfParameters) { k.Memory = math.MaxUint32 + 1 }},
		{"iterations truncation", func(k *KdfParameters) { k.Iterations = math.MaxUint32 + 1 }},
		{"parallelism truncation", func(k *KdfParameters) { k.Parallelism = 256 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := *k
			tc.change(&c)
			if err := validateKDF(&c, &DecodeLimits{MaxAESRounds: math.MaxUint64, MaxArgonMemoryBytes: math.MaxUint64, MaxArgonIterations: math.MaxUint64, MaxArgonParallelism: math.MaxUint32}); err == nil {
				t.Fatal("accepted invalid KDF")
			}
		})
	}
}

func TestLimitedDuplicateAndMalformedFields(t *testing.T) {
	limits := DecodeLimits{MaxHeaderBytes: 4096, MaxAESRounds: 10, MaxArgonMemoryBytes: 65536, MaxArgonIterations: 2, MaxArgonParallelism: 2}
	h := NewKDBX3Header()
	h.FileHeaders.TransformRounds = 1
	var original bytes.Buffer
	if err := h.writeTo(&original); err != nil {
		t.Fatal(err)
	}
	data := original.Bytes()
	var duplicate bytes.Buffer
	duplicate.Write(data[:12])
	if err := writeTo31Header(&duplicate, headerIDCipherID, CipherAES); err != nil {
		t.Fatal(err)
	}
	duplicate.Write(data[12:])
	var parsed DBHeader
	if err := parsed.readLimited(&duplicate, &limits); err == nil {
		t.Fatal("accepted duplicate outer header")
	}

	item := func(typ byte, name string, value []byte) []byte {
		var b bytes.Buffer
		b.WriteByte(typ)
		binary.Write(&b, binary.LittleEndian, uint32(len(name)))
		b.WriteString(name)
		binary.Write(&b, binary.LittleEndian, uint32(len(value)))
		b.Write(value)
		return b.Bytes()
	}
	uuid := item(variantDictionaryTypeBinary, "$UUID", KdfAES4)
	salt := item(variantDictionaryTypeBinary, "S", make([]byte, 32))
	for _, bad := range [][]byte{
		append(append([]byte{}, uuid...), uuid...),
		item(variantDictionaryTypeUInt64, "P", make([]byte, 8)),
	} {
		dict := append([]byte{0, 1}, uuid...)
		dict = append(dict, salt...)
		dict = append(dict, bad...)
		dict = append(dict, 0)
		if err := validateDictionary(dict, true); err == nil {
			t.Fatal("accepted malformed KDF dictionary")
		}
	}
	shortSalt := append([]byte{0, 1}, uuid...)
	shortSalt = append(shortSalt, item(variantDictionaryTypeBinary, "S", make([]byte, 31))...)
	shortSalt = append(shortSalt, 0)
	if err := validateDictionary(shortSalt, true); err == nil {
		t.Fatal("accepted short KDF salt")
	}
}

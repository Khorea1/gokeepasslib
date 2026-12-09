package gokeepasslib

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
)

func bodyFixture(t *testing.T, compressed bool) ([]byte, int, int) {
	t.Helper()
	db := NewDatabase(WithDatabaseKDBXVersion3())
	db.Credentials = NewPasswordCredentials("disposable")
	db.Header.FileHeaders.TransformRounds = 1
	if !compressed {
		db.Header.FileHeaders.CompressionFlags = 0
	}
	db.Content.Meta.DatabaseName = string(bytes.Repeat([]byte("x"), 8192))
	var out bytes.Buffer
	if err := NewEncoder(&out).Encode(db); err != nil {
		t.Fatal(err)
	}
	data := out.Bytes()
	decoded := NewDatabase()
	decoded.Credentials = NewPasswordCredentials("disposable")
	if err := NewDecoder(bytes.NewReader(data)).Decode(decoded); err != nil {
		t.Fatal(err)
	}
	return data, len(data) - len(decoded.Header.RawData), len(decoded.Content.RawData)
}

func decodeBodyFixture(r io.Reader, limits *DecodeLimits) error {
	db := NewDatabase()
	db.Credentials = NewPasswordCredentials("disposable")
	d := NewDecoder(r)
	d.Limits = limits
	return d.Decode(db)
}

func TestBodyAndDecompressedLimits(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "gzip"}[compressed], func(t *testing.T) {
			data, bodySize, outputSize := bodyFixture(t, compressed)
			limits := DecodeLimits{MaxHeaderBytes: 4096, MaxAESRounds: 1, MaxBodyBytes: uint64(bodySize), MaxDecompressedBytes: uint64(outputSize)}
			if err := decodeBodyFixture(bytes.NewReader(data), &limits); err != nil {
				t.Fatalf("exact limits: %v", err)
			}
			limits.MaxBodyBytes--
			if err := decodeBodyFixture(bytes.NewReader(data), &limits); !errors.Is(err, ErrKDFLimitExceeded) {
				t.Fatalf("body limit: %v", err)
			}
			limits.MaxBodyBytes = math.MaxUint64
			limits.MaxDecompressedBytes--
			if err := decodeBodyFixture(bytes.NewReader(data), &limits); !errors.Is(err, ErrKDFLimitExceeded) {
				t.Fatalf("output limit: %v", err)
			}
			limits.MaxDecompressedBytes = math.MaxUint64
			if err := decodeBodyFixture(bytes.NewReader(data), &limits); err != nil {
				t.Fatalf("large limits: %v", err)
			}
			limits.MaxBodyBytes = 0
			if err := decodeBodyFixture(bytes.NewReader(data), &limits); !errors.Is(err, ErrKDFLimitExceeded) {
				t.Fatalf("zero body limit: %v", err)
			}
			limits.MaxBodyBytes = math.MaxUint64
			limits.MaxDecompressedBytes = 0
			if err := decodeBodyFixture(bytes.NewReader(data), &limits); !errors.Is(err, ErrKDFLimitExceeded) {
				t.Fatalf("zero output limit: %v", err)
			}
		})
	}
}

type failingBodyReader struct{ err error }

func (r failingBodyReader) Read([]byte) (int, error) { return 0, r.err }

func TestBodyReaderError(t *testing.T) {
	data, _, _ := bodyFixture(t, true)
	failure := errors.New("body read failed")
	for _, limits := range []*DecodeLimits{nil, {MaxHeaderBytes: 4096, MaxAESRounds: 1, MaxBodyBytes: math.MaxUint64, MaxDecompressedBytes: math.MaxUint64}} {
		r := io.MultiReader(bytes.NewReader(data), failingBodyReader{failure})
		if err := decodeBodyFixture(r, limits); !errors.Is(err, failure) {
			t.Fatalf("reader error: %v", err)
		}
	}
}

func TestMalformedGzipBody(t *testing.T) {
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write([]byte("disposable content")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
		want   error
	}{
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }, io.ErrUnexpectedEOF},
		{"checksum", func(b []byte) []byte { b[len(b)-8] ^= 1; return b }, gzip.ErrChecksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := NewDatabase(WithDatabaseKDBXVersion3())
			db.Credentials = NewPasswordCredentials("disposable")
			db.Header.FileHeaders.TransformRounds = 1
			var out bytes.Buffer
			if err := db.Header.writeTo(&out); err != nil {
				t.Fatal(err)
			}
			key, err := db.getTransformedKey()
			if err != nil {
				t.Fatal(err)
			}
			db.Header.FileHeaders.CompressionFlags = 0
			body, err := encodeRawContent(db, tc.mutate(bytes.Clone(compressed.Bytes())), key)
			if err != nil {
				t.Fatal(err)
			}
			out.Write(body)
			limits := &DecodeLimits{MaxHeaderBytes: 4096, MaxAESRounds: 1, MaxBodyBytes: uint64(len(body)), MaxDecompressedBytes: 18}
			for _, l := range []*DecodeLimits{nil, limits} {
				if err := decodeBodyFixture(bytes.NewReader(out.Bytes()), l); !errors.Is(err, tc.want) {
					t.Fatalf("gzip error: %v, want %v", err, tc.want)
				}
			}
		})
	}
}

func TestCipherBodyRoundTrips(t *testing.T) {
	for _, v4 := range []bool{false, true} {
		for _, cipher := range []struct {
			name string
			id   []byte
			iv   int
		}{
			{"aes", CipherAES, 16},
			{"twofish", CipherTwoFish, 16},
			{"chacha", CipherChaCha20, 12},
		} {
			for _, compressed := range []bool{false, true} {
				t.Run(fmt.Sprintf("v4=%t/%s/gzip=%t", v4, cipher.name, compressed), func(t *testing.T) {
					option := WithDatabaseKDBXVersion3()
					if v4 {
						option = WithDatabaseKDBXVersion4()
					}
					db := NewDatabase(option)
					db.Credentials = NewPasswordCredentials("disposable")
					db.Header.FileHeaders.CipherID = cipher.id
					db.Header.FileHeaders.EncryptionIV = make([]byte, cipher.iv)
					db.Header.FileHeaders.TransformRounds = 1
					if v4 {
						db.Header.FileHeaders.KdfParameters.Memory = 32768
					}
					if !compressed {
						db.Header.FileHeaders.CompressionFlags = 0
					}
					var out bytes.Buffer
					if err := NewEncoder(&out).Encode(db); err != nil {
						t.Fatal(err)
					}
					limits := &DecodeLimits{MaxHeaderBytes: 4096, MaxAESRounds: 1, MaxArgonMemoryBytes: 65536, MaxArgonIterations: math.MaxUint64, MaxArgonParallelism: math.MaxUint32, MaxBodyBytes: math.MaxUint64, MaxDecompressedBytes: math.MaxUint64}
					if err := decodeBodyFixture(bytes.NewReader(out.Bytes()), limits); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

func TestCBCInvalidPadding(t *testing.T) {
	for _, cipher := range [][]byte{CipherAES, CipherTwoFish} {
		db := NewDatabase(WithDatabaseKDBXVersion3())
		db.Header.FileHeaders.CipherID = cipher
		db.Header.FileHeaders.EncryptionIV = make([]byte, 16)
		key := make([]byte, 32)
		manager, err := db.GetEncrypterManager(key)
		if err != nil {
			t.Fatal(err)
		}
		invalid := make([]byte, 16)
		invalid[14], invalid[15] = 1, 2
		if err := decodeRawContent(db, manager.Encrypt(invalid), key); !errors.Is(err, errDatabaseIntegrityFailed) {
			t.Fatalf("invalid padding: %v", err)
		}
		if err := decodeRawContent(db, []byte{1}, key); !errors.Is(err, errDatabaseIntegrityFailed) {
			t.Fatalf("short ciphertext: %v", err)
		}
	}
}

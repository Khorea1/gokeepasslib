package gokeepasslib

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"
)

func xmlChain(depth int) string {
	var builder strings.Builder
	builder.WriteString("<KeePassFile>")
	for i := 0; i < depth; i++ {
		builder.WriteString("<g>")
	}
	for i := 0; i < depth; i++ {
		builder.WriteString("</g>")
	}
	builder.WriteString("</KeePassFile>")
	return builder.String()
}

func TestCheckXMLDepth(t *testing.T) {
	tests := []struct {
		name      string
		document  string
		limit     uint64
		exceeded  bool
		malformed bool
	}{
		{"empty", "", 1, false, false},
		{"single element", "<KeePassFile/>", 1, false, false},
		{"root only", "<KeePassFile></KeePassFile>", 1, false, false},
		{"nested at limit", "<a><b/></a>", 2, false, false},
		{"nested over limit", "<a><b/></a>", 1, true, false},
		{"siblings", "<a><b/><c/></a>", 2, false, false},
		{"self closing", "<a><b/><b/></a>", 2, false, false},
		{"unicode names", "<a><ção/></a>", 2, false, false},
		{"attributes and text", `<a x="1">text<b>more</b></a>`, 2, false, false},
		{"attributes over limit", `<a x="1">text<b>more</b></a>`, 1, true, false},
		{"malformed", "<a><b></a>", 2, false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := bytes.NewReader([]byte(test.document))
			err := checkXMLDepth(reader, test.limit)
			switch {
			case test.exceeded:
				if !errors.Is(err, ErrXMLDepthExceeded) {
					t.Fatalf("error = %v, want ErrXMLDepthExceeded", err)
				}
			case test.malformed:
				if err == nil || errors.Is(err, ErrXMLDepthExceeded) {
					t.Fatalf("malformed XML error = %v", err)
				}
			case err != nil:
				t.Fatalf("unexpected error: %v", err)
			}
			rest, readErr := io.ReadAll(reader)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(rest) != test.document {
				t.Fatalf("reader was not restored: got %q", rest)
			}
		})
	}
}

func TestCheckXMLDepthBoundary(t *testing.T) {
	for _, depth := range []int{1, 2, 10, 1024} {
		document := []byte(xmlChain(depth))
		max := uint64(depth + 1)
		if err := checkXMLDepth(bytes.NewReader(document), max); err != nil {
			t.Fatalf("depth %d at limit %d: %v", depth, max, err)
		}
		if err := checkXMLDepth(bytes.NewReader(document), max-1); !errors.Is(err, ErrXMLDepthExceeded) {
			t.Fatalf("depth %d below limit %d: %v", depth, max-1, err)
		}
	}
}

func deepDatabaseBytes(t *testing.T, version int, depth int) []byte {
	t.Helper()
	var db *Database
	if version == 3 {
		db = NewDatabase(WithDatabaseKDBXVersion3())
		db.Header.FileHeaders.TransformRounds = 1
	} else {
		db = NewDatabase(WithDatabaseKDBXVersion4())
	}
	db.Credentials = NewPasswordCredentials("disposable")
	root := NewGroup()
	root.Name = "Root"
	current := &root
	for i := 0; i < depth; i++ {
		child := NewGroup()
		child.Name = "g"
		current.Groups = []Group{child}
		current = &current.Groups[0]
	}
	db.Content.Root.Groups = []Group{root}
	var out bytes.Buffer
	if err := NewEncoder(&out).Encode(db); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func decodeWithDepth(t *testing.T, data []byte, maxDepth uint64) (*Database, error) {
	t.Helper()
	db := NewDatabase()
	db.Credentials = NewPasswordCredentials("disposable")
	limits := DecodeLimits{
		MaxHeaderBytes:       1 << 20,
		MaxBodyBytes:         64 << 20,
		MaxDecompressedBytes: 128 << 20,
		MaxAESRounds:         1_000_000,
		MaxArgonMemoryBytes:  256 << 20,
		MaxArgonIterations:   10,
		MaxArgonParallelism:  16,
		MaxXMLDepth:          maxDepth,
	}
	decoder := NewDecoder(bytes.NewReader(data))
	decoder.Limits = &limits
	return db, decoder.Decode(db)
}

func decodedXMLDepth(t *testing.T, db *Database) int {
	t.Helper()
	reader := bytes.NewReader(db.Content.RawData)
	if db.Header.IsKdbx4() {
		inner := new(InnerHeader)
		if err := inner.readFrom(reader); err != nil {
			t.Fatal(err)
		}
	}
	decoder := xml.NewDecoder(reader)
	depth, max := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return max
		}
		if err != nil {
			t.Fatal(err)
		}
		switch token.(type) {
		case xml.StartElement:
			depth++
			if depth > max {
				max = depth
			}
		case xml.EndElement:
			depth--
		}
	}
}

func TestDecodeXMLDepthBoundary(t *testing.T) {
	for _, version := range []int{3, 4} {
		t.Run(fmt.Sprintf("kdbx%d", version), func(t *testing.T) {
			data := deepDatabaseBytes(t, version, 8)
			db, err := decodeWithDepth(t, data, math.MaxUint64)
			if err != nil {
				t.Fatalf("unbounded decode: %v", err)
			}
			depth := decodedXMLDepth(t, db)
			if depth < 2 {
				t.Fatalf("measured depth = %d", depth)
			}
			if _, err := decodeWithDepth(t, data, uint64(depth)); err != nil {
				t.Fatalf("decode at measured depth %d: %v", depth, err)
			}
			if _, err := decodeWithDepth(t, data, uint64(depth-1)); !errors.Is(err, ErrXMLDepthExceeded) {
				t.Fatalf("decode below measured depth: %v", err)
			}
			if _, err := decodeWithDepth(t, data, 0); err != nil {
				t.Fatalf("zero depth limit did not disable the check: %v", err)
			}
		})
	}
}

func TestDecodeXMLDepthRejectsDeepDatabase(t *testing.T) {
	for _, version := range []int{3, 4} {
		t.Run(fmt.Sprintf("kdbx%d", version), func(t *testing.T) {
			data := deepDatabaseBytes(t, version, 1100)
			if _, err := decodeWithDepth(t, data, 1024); !errors.Is(err, ErrXMLDepthExceeded) {
				t.Fatalf("deep database was accepted: %v", err)
			}
			if _, err := decodeWithDepth(t, data, 0); err != nil {
				t.Fatalf("disabled depth check: %v", err)
			}
		})
	}
}

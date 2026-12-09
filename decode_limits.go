package gokeepasslib

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
)

// ErrKDFLimitExceeded indicates that a decode resource cost exceeds policy.
var ErrKDFLimitExceeded = errors.New("gokeepasslib: decode limit exceeded")

// ErrXMLDepthExceeded indicates that the decrypted XML nests deeper than the
// configured limit.
var ErrXMLDepthExceeded = errors.New("gokeepasslib: xml depth exceeded")

// DecodeLimits bounds resources consumed when decoding an untrusted database.
// Zero is a zero budget, not an unlimited value, except for MaxXMLDepth, where
// zero disables the depth check so that callers that predate the field keep the
// legacy behavior. These are operational limits, not guarantees on total memory
// use or execution time.
type DecodeLimits struct {
	MaxHeaderBytes       uint64
	MaxBodyBytes         uint64
	MaxDecompressedBytes uint64
	MaxAESRounds         uint64
	MaxArgonMemoryBytes  uint64
	MaxArgonIterations   uint64
	MaxArgonParallelism  uint32
	// MaxXMLDepth bounds the nesting depth of XML elements in the decrypted
	// content; the document element is depth 1. A positive value rejects a
	// document before encoding/xml builds its recursive tree. Zero disables the
	// check.
	MaxXMLDepth uint64
}

// checkXMLDepth scans the XML stream and returns ErrXMLDepthExceeded as soon as
// an element nests deeper than limit. It leaves r positioned where it started.
// Tokenization holds only the current element path, so memory is proportional
// to depth rather than to the document size.
func checkXMLDepth(r *bytes.Reader, limit uint64) error {
	offset, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	defer r.Seek(offset, io.SeekStart)

	decoder := xml.NewDecoder(r)
	var depth uint64
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch token.(type) {
		case xml.StartElement:
			depth++
			if depth > limit {
				return fmt.Errorf("%w: depth %d exceeds %d", ErrXMLDepthExceeded, depth, limit)
			}
		case xml.EndElement:
			if depth > 0 {
				depth--
			}
		}
	}
}

func (h *DBHeader) readLimited(r io.Reader, limits *DecodeLimits) error {
	var raw bytes.Buffer
	read := func(n uint64) ([]byte, error) {
		if n > limits.MaxHeaderBytes || uint64(raw.Len()) > limits.MaxHeaderBytes-n || n > uint64(int(^uint(0)>>1)) {
			return nil, fmt.Errorf("%w: header bytes", ErrKDFLimitExceeded)
		}
		data := make([]byte, int(n))
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}
		raw.Write(data)
		return data, nil
	}
	sig, err := read(12)
	if err != nil {
		return err
	}
	h.Signature = new(Signature)
	if err := binary.Read(bytes.NewReader(sig), binary.LittleEndian, h.Signature); err != nil {
		return err
	}
	if h.Signature.BaseSignature != BaseSignature || h.Signature.SecondarySignature != SecondarySignature ||
		(h.Signature.MajorVersion != 3 && h.Signature.MajorVersion != 4) ||
		(h.Signature.MajorVersion == 3 && h.Signature.MinorVersion != 1) ||
		(h.Signature.MajorVersion == 4 && h.Signature.MinorVersion > 1) {
		return fmt.Errorf("gokeepasslib: unsupported signature or version")
	}
	h.FileHeaders = new(FileHeaders)
	seen := make(map[byte]bool)
	for {
		framing := uint64(3)
		if h.IsKdbx4() {
			framing = 5
		}
		prefix, err := read(framing)
		if err != nil {
			return err
		}
		id := prefix[0]
		if seen[id] {
			return fmt.Errorf("gokeepasslib: duplicate header field")
		}
		seen[id] = true
		var n uint64
		if h.IsKdbx4() {
			n = uint64(binary.LittleEndian.Uint32(prefix[1:]))
		} else {
			n = uint64(binary.LittleEndian.Uint16(prefix[1:]))
		}
		data, err := read(n)
		if err != nil {
			return err
		}
		if id == headerIDHeaderEnd {
			if !bytes.Equal(data, []byte{13, 10, 13, 10}) {
				return fmt.Errorf("gokeepasslib: invalid header terminator")
			}
			break
		}
		if err := validateHeaderField(id, data, h.IsKdbx4()); err != nil {
			return err
		}
		if err := h.FileHeaders.readFileHeader(id, data); err != nil {
			return err
		}
	}
	for _, id := range []byte{headerIDCipherID, headerIDCompressionsFlags, headerIDMasterSeed, headerIDEncryptionIV} {
		if !seen[id] {
			return fmt.Errorf("gokeepasslib: missing header field %d", id)
		}
	}
	if h.IsKdbx4() {
		if !seen[headerIDKdfParameters] {
			return fmt.Errorf("gokeepasslib: missing KDF parameters")
		}
		if err := validateKDF(h.FileHeaders.KdfParameters, limits); err != nil {
			return err
		}
	} else {
		for _, id := range []byte{headerIDTransformSeed, headerIDTransformRounds, headerIDProtectedStreamKey, headerIDStreamStartBytes, headerIDInnerRandomStream} {
			if !seen[id] {
				return fmt.Errorf("gokeepasslib: missing header field %d", id)
			}
		}
		if h.FileHeaders.TransformRounds > limits.MaxAESRounds {
			return fmt.Errorf("%w: AES rounds", ErrKDFLimitExceeded)
		}
	}
	h.RawData = raw.Bytes()
	return nil
}

func validateHeaderField(id byte, data []byte, v4 bool) error {
	invalid := func() error { return fmt.Errorf("gokeepasslib: invalid header field") }
	switch id {
	case headerIDComment:
	case headerIDCipherID:
		if len(data) != 16 {
			return invalid()
		}
	case headerIDCompressionsFlags, headerIDInnerRandomStream:
		if len(data) != 4 || (v4 && id == headerIDInnerRandomStream) {
			return invalid()
		}
	case headerIDMasterSeed:
		if len(data) != 32 {
			return invalid()
		}
	case headerIDTransformSeed, headerIDProtectedStreamKey, headerIDStreamStartBytes:
		if v4 || len(data) != 32 {
			return invalid()
		}
	case headerIDTransformRounds:
		if v4 || len(data) != 8 {
			return invalid()
		}
	case headerIDEncryptionIV:
		if len(data) != 12 && len(data) != 16 {
			return invalid()
		}
	case headerIDKdfParameters, headerIDPublicCustomData:
		if !v4 {
			return invalid()
		}
		if err := validateDictionary(data, id == headerIDKdfParameters); err != nil {
			return err
		}
	default:
		return fmt.Errorf("gokeepasslib: unknown header field")
	}
	return nil
}

func validateDictionary(data []byte, kdf bool) error {
	if len(data) < 3 || binary.LittleEndian.Uint16(data[:2]) != 0x100 {
		return fmt.Errorf("gokeepasslib: invalid dictionary version")
	}
	data = data[2:]
	seen := make(map[string]bool)
	for {
		if len(data) == 0 {
			return io.ErrUnexpectedEOF
		}
		typ := data[0]
		data = data[1:]
		if typ == 0 {
			if len(data) != 0 {
				return fmt.Errorf("gokeepasslib: trailing dictionary data")
			}
			break
		}
		if len(data) < 4 {
			return io.ErrUnexpectedEOF
		}
		n := uint64(binary.LittleEndian.Uint32(data[:4]))
		data = data[4:]
		if n > uint64(len(data)) {
			return io.ErrUnexpectedEOF
		}
		name := string(data[:int(n)])
		data = data[int(n):]
		if seen[name] {
			return fmt.Errorf("gokeepasslib: duplicate dictionary key")
		}
		seen[name] = true
		if len(data) < 4 {
			return io.ErrUnexpectedEOF
		}
		n = uint64(binary.LittleEndian.Uint32(data[:4]))
		data = data[4:]
		if n > uint64(len(data)) {
			return io.ErrUnexpectedEOF
		}
		value := data[:int(n)]
		data = data[int(n):]
		switch typ {
		case variantDictionaryTypeUInt32, variantDictionaryTypeInt32:
			if len(value) != 4 {
				return fmt.Errorf("gokeepasslib: invalid dictionary width")
			}
		case variantDictionaryTypeUInt64, variantDictionaryTypeInt64:
			if len(value) != 8 {
				return fmt.Errorf("gokeepasslib: invalid dictionary width")
			}
		case variantDictionaryTypeFlag:
			if len(value) != 1 {
				return fmt.Errorf("gokeepasslib: invalid dictionary width")
			}
		case variantDictionaryTypeString, variantDictionaryTypeBinary:
		default:
			return fmt.Errorf("gokeepasslib: invalid dictionary type")
		}
		if kdf {
			var expected byte
			switch name {
			case "$UUID", "S", "K", "A":
				expected = variantDictionaryTypeBinary
			case "R", "M", "I":
				expected = variantDictionaryTypeUInt64
			case "P", "V":
				expected = variantDictionaryTypeUInt32
			default:
				return fmt.Errorf("gokeepasslib: unknown KDF parameter")
			}
			if typ != expected || (name == "$UUID" && len(value) != 16) || (name == "S" && len(value) != 32) {
				return fmt.Errorf("gokeepasslib: invalid KDF parameter")
			}
		}
	}
	if kdf && (!seen["$UUID"] || !seen["S"]) {
		return fmt.Errorf("gokeepasslib: missing KDF UUID or salt")
	}
	return nil
}

func validateKDF(k *KdfParameters, limits *DecodeLimits) error {
	d := k.RawData
	if len(k.SecretKey) != 0 || len(k.AssocData) != 0 {
		return fmt.Errorf("gokeepasslib: unsupported KDF parameters")
	}
	if bytes.Equal(k.UUID, KdfAES4) || bytes.Equal(k.UUID, KdfAES3) {
		if d.Get("R") == nil {
			return fmt.Errorf("gokeepasslib: missing AES rounds")
		}
		if k.Rounds > limits.MaxAESRounds {
			return fmt.Errorf("%w: AES rounds", ErrKDFLimitExceeded)
		}
		return nil
	}
	if !bytes.Equal(k.UUID, KdfArgon2) && !bytes.Equal(k.UUID, kdfArgon2id) {
		return fmt.Errorf("gokeepasslib: unknown KDF")
	}
	for _, key := range []string{"P", "M", "I", "V"} {
		if d.Get(key) == nil {
			return fmt.Errorf("gokeepasslib: missing KDF parameter %s", key)
		}
	}
	if k.Parallelism > limits.MaxArgonParallelism || k.Iterations > limits.MaxArgonIterations || k.Memory > limits.MaxArgonMemoryBytes {
		return fmt.Errorf("%w: Argon2 cost", ErrKDFLimitExceeded)
	}
	if len(k.SecretKey) != 0 || len(k.AssocData) != 0 || k.Version != 19 || k.Parallelism == 0 || k.Parallelism > 255 || k.Iterations == 0 || k.Iterations > math.MaxUint32 || k.Memory > math.MaxUint32 || k.Memory%1024 != 0 || k.Memory/1024 < 8*uint64(k.Parallelism) {
		return fmt.Errorf("gokeepasslib: invalid or excessive Argon2 parameters")
	}
	return nil
}

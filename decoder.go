package gokeepasslib

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
)

var (
	errInvalidHMACKey          = errors.New("Wrong password? HMAC-SHA256 of header mismatching")
	errDatabaseIntegrityFailed = errors.New("Wrong password? Database integrity check failed")
)

// Decoder stores a reader which is expected to be in kdbx format
type Decoder struct {
	r io.Reader
	// Limits bounds untrusted input costs. Nil preserves legacy resource policy.
	Limits *DecodeLimits
}

// NewDecoder creates a new decoder with reader r, identical to gokeepasslib.Decoder{r}
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{r: r}
}

// Decode populates given database with the data of Decoder reader
func (d *Decoder) Decode(db *Database) error {
	// Read header
	db.Header = new(DBHeader)
	if d.Limits == nil {
		if err := db.Header.readFrom(d.r); err != nil {
			return err
		}
	} else if err := db.Header.readLimited(d.r, d.Limits); err != nil {
		return err
	}

	// Calculate transformed key to decrypt and calculate HMAC
	transformedKey, err := db.getTransformedKey()
	if err != nil {
		return err
	}

	// Read hashes and validate them (Kdbx v4)
	if db.Header.IsKdbx4() {
		db.Hashes = new(DBHashes)
		err := db.Hashes.readFrom(d.r)
		if err != nil {
			return err
		}

		if db.Options.ValidateHashes {
			err = db.Header.ValidateSha256(db.Hashes.Sha256)
			if err != nil {
				return err
			}

			hmacKey := buildHmacKey(db, transformedKey)
			err = db.Header.ValidateHmacSha256(hmacKey, db.Hashes.Hmac)
			if err != nil {
				return errInvalidHMACKey
			}
		}
	}

	// Decode raw content
	var bodyLimit *uint64
	if d.Limits != nil {
		bodyLimit = &d.Limits.MaxBodyBytes
	}
	rawContent, err := readDecodeBytes(d.r, bodyLimit, "body bytes")
	if err != nil {
		return err
	}

	if err := decodeRawContent(db, rawContent, transformedKey); err != nil {
		return err
	}
	if db.Header.FileHeaders.CompressionFlags == GzipCompressionFlag {
		r, err := gzip.NewReader(bytes.NewReader(db.Content.RawData))
		if err != nil {
			return err
		}
		var limit *uint64
		if d.Limits != nil {
			limit = &d.Limits.MaxDecompressedBytes
		}
		db.Content.RawData, err = readDecodeBytes(r, limit, "decompressed bytes")
		r.Close()
		if err != nil {
			return err
		}
	} else if d.Limits != nil && uint64(len(db.Content.RawData)) > d.Limits.MaxDecompressedBytes {
		return fmt.Errorf("%w: decompressed bytes", ErrKDFLimitExceeded)
	}

	contentReader := bytes.NewReader(db.Content.RawData)

	// Read InnerHeader (Kdbx v4)
	if db.Header.IsKdbx4() {
		db.Content.InnerHeader = new(InnerHeader)
		err = db.Content.InnerHeader.readFrom(contentReader)
		if err != nil {
			return err
		}
	}

	// Bound the XML nesting before encoding/xml builds the recursive tree.
	if d.Limits != nil && d.Limits.MaxXMLDepth > 0 {
		if err := checkXMLDepth(contentReader, d.Limits.MaxXMLDepth); err != nil {
			return err
		}
	}

	// Decode xml
	xmlDecoder := xml.NewDecoder(contentReader)
	return xmlDecoder.Decode(db.Content)
}

func readDecodeBytes(r io.Reader, limit *uint64, resource string) ([]byte, error) {
	if limit != nil && *limit < math.MaxInt64 {
		r = io.LimitReader(r, int64(*limit)+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if limit != nil && uint64(len(data)) > *limit {
		return nil, fmt.Errorf("%w: %s", ErrKDFLimitExceeded, resource)
	}
	return data, nil
}

func decodeRawContent(db *Database, content []byte, transformedKey []byte) error {
	var err error
	// Initialize content
	db.Content = new(DBContent)

	if db.Header.IsKdbx4() {
		// Decompose content blocks
		// In Kdbx v4 you must parse blocks before decrypt
		reader := bytes.NewReader(content)
		content, err = decomposeContentBlocks4(reader, db.Header.FileHeaders.MasterSeed, transformedKey)
		if err != nil {
			return err
		}
	} else {
		// In Kdbx v3.1 you must decrypt before parse blocks
		reader := bytes.NewReader(content)
		content, err = io.ReadAll(reader)
		if err != nil {
			return err
		}
	}

	// Decrypt content
	encrypter, err := db.GetEncrypterManager(transformedKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(db.Header.FileHeaders.CipherID, CipherChaCha20) && (len(content) == 0 || len(content)%16 != 0) {
		return errDatabaseIntegrityFailed
	}
	decryptedContent := encrypter.Decrypt(content)
	if !bytes.Equal(db.Header.FileHeaders.CipherID, CipherChaCha20) {
		padding := int(decryptedContent[len(decryptedContent)-1])
		if padding == 0 || padding > 16 {
			return errDatabaseIntegrityFailed
		}
		for _, b := range decryptedContent[len(decryptedContent)-padding:] {
			if int(b) != padding {
				return errDatabaseIntegrityFailed
			}
		}
		decryptedContent = decryptedContent[:len(decryptedContent)-padding]
	}

	// Check for StreamStartBytes (Kdbx v3.1)
	if !db.Header.IsKdbx4() {
		startBytes := db.Header.FileHeaders.StreamStartBytes
		if len(decryptedContent) < len(startBytes) || !reflect.DeepEqual(decryptedContent[:len(startBytes)], startBytes) {
			return errDatabaseIntegrityFailed
		}

		decryptedContent = decryptedContent[len(startBytes):]
	}

	// Decompose content blocks and update reader
	// Kdbx v3.1 content must be read after decryption
	if !db.Header.IsKdbx4() {
		reader := bytes.NewReader(decryptedContent)
		decryptedContent, err = decomposeContentBlocks31(reader)
		if err != nil {
			return err
		}
	}

	db.Content.RawData = decryptedContent
	return nil
}

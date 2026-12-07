package main

// Streaming file encryption (reference solution), a STREAM-style construction.
//
// header  = "CSBF" || version(1) || chunk_size(4) || nonce_prefix(7)
// chunk_i = AES-256-GCM(key, nonce = prefix || i (4 bytes) || last_flag (1 byte), aad = header)
// Chunks cannot be reordered, dropped, duplicated or moved between files, and a
// missing final chunk is detected. Decryption writes to a temporary file that is
// renamed into place only after the whole file has been authenticated.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
)

const (
	magic     = "CSBF\x01"
	chunkSize = 64 * 1024
	tagSize   = 16
	prefixLen = 7
	headerLen = len(magic) + 4 + prefixLen
)

func fileAEAD() (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("FILE_ENCRYPTION_KEY"))
	if err != nil {
		return nil, errors.New("FILE_ENCRYPTION_KEY is not valid base64")
	}
	if len(key) != 32 {
		return nil, errors.New("FILE_ENCRYPTION_KEY must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func chunkNonce(prefix []byte, index uint64, last bool) ([]byte, error) {
	if index >= 1<<32 {
		return nil, errors.New("file too large")
	}
	var flag byte
	if last {
		flag = 1
	}
	nonce := append(append(make([]byte, 0, prefixLen+5), prefix...), 0, 0, 0, 0, flag)
	binary.BigEndian.PutUint32(nonce[prefixLen:], uint32(index))
	return nonce, nil
}

// readChunk reads up to n bytes; it returns fewer only at the end of the input.
func readChunk(r io.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	got, err := io.ReadFull(r, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return buf[:got], nil
	}
	if err != nil {
		return nil, err
	}
	return buf, nil
}

func encryptFile(srcPath string, dstPath string) error {
	aead, err := fileAEAD()
	if err != nil {
		return err
	}
	prefix := make([]byte, prefixLen)
	if _, err := rand.Read(prefix); err != nil {
		return err
	}
	header := make([]byte, 0, headerLen)
	header = append(header, magic...)
	header = binary.BigEndian.AppendUint32(header, chunkSize)
	header = append(header, prefix...)

	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer dst.Close()
	if _, err := dst.Write(header); err != nil {
		return err
	}
	current, err := readChunk(src, chunkSize)
	if err != nil {
		return err
	}
	for index := uint64(0); ; index++ {
		next, err := readChunk(src, chunkSize)
		if err != nil {
			return err
		}
		last := len(next) == 0
		nonce, err := chunkNonce(prefix, index, last)
		if err != nil {
			return err
		}
		if _, err := dst.Write(aead.Seal(nil, nonce, current, header)); err != nil {
			return err
		}
		if last {
			break
		}
		current = next
	}
	return dst.Close()
}

func decryptFile(srcPath string, dstPath string) (err error) {
	aead, err := fileAEAD()
	if err != nil {
		return err
	}
	tmp := dstPath + ".partial"
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer out.Close()
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(src, header); err != nil || !bytes.HasPrefix(header, []byte(magic)) {
		return errors.New("not an encrypted file")
	}
	if binary.BigEndian.Uint32(header[len(magic):]) != chunkSize {
		return errors.New("unsupported chunk size")
	}
	prefix := header[headerLen-prefixLen:]
	current, err := readChunk(src, chunkSize+tagSize)
	if err != nil {
		return err
	}
	for index := uint64(0); ; index++ {
		next, err := readChunk(src, chunkSize+tagSize)
		if err != nil {
			return err
		}
		last := len(next) == 0
		nonce, err := chunkNonce(prefix, index, last)
		if err != nil {
			return err
		}
		plain, err := aead.Open(nil, nonce, current, header)
		if err != nil {
			return errors.New("file is corrupted or was tampered with")
		}
		if _, err := out.Write(plain); err != nil {
			return err
		}
		if last {
			break
		}
		current = next
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

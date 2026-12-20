package main

// Merkle Tree Certificate verification (reference solution).
//
// Landmark-relative certificates of draft-ietf-plants-merkle-tree-certs-07 in the task's simplified binary encoding: the
// log entry is rebuilt from the certificate, its subtree inclusion proof is evaluated as in Section 4.3.2 (RFC 9162
// Section 2.1.3.2 relative to the subtree), and the result must be the trusted landmark subtree hash for the
// certificate's own log number and subtree, so the serial (log number and index) is bound to the proof. Issuer,
// revocation, validity and the hostname are checked as well. Cosigned certificates are not accepted.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"strconv"
	"strings"
)

const indexBits = 48

type mtcCertificate struct {
	serial, notBefore, notAfter, start, end uint64
	issuer, subject, spki, proof            []byte
}

type landmark struct {
	log, start, end uint64
	hash            string
}

type reader struct {
	data []byte
	pos  int
}

func (r *reader) take(n int) []byte {
	if r.pos < 0 || n < 0 || r.pos+n > len(r.data) {
		r.pos = -1
		return nil
	}
	out := r.data[r.pos : r.pos+n]
	r.pos += n
	return out
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *reader) vec(lengthBytes, min, max int) []byte {
	n := 0
	for _, x := range r.take(lengthBytes) {
		n = n<<8 | int(x)
	}
	if r.pos < 0 || n < min || n > max {
		r.pos = -1
		return nil
	}
	return r.take(n)
}

func parseCertificate(data []byte) (*mtcCertificate, error) {
	r := &reader{data: data}
	c := &mtcCertificate{serial: r.u64(), issuer: r.vec(1, 1, 255), notBefore: r.u64(), notAfter: r.u64(),
		subject: r.vec(1, 1, 255), spki: r.vec(2, 1, 65535), start: r.u64(), end: r.u64(), proof: r.vec(2, 0, 65535)}
	if r.pos < 0 {
		return nil, errors.New("truncated or malformed certificate")
	}
	if r.pos != len(data) {
		return nil, errors.New("trailing data after the certificate")
	}
	if len(c.proof)%sha256.Size != 0 {
		return nil, errors.New("the inclusion proof is not a sequence of SHA-256 hashes")
	}
	return c, nil
}

// logEntry is the MTCLogEntry: no extensions, type tbs_cert_entry, then issuer, validity, subject and the key's hash.
func logEntry(c *mtcCertificate) []byte {
	var e bytes.Buffer
	e.Write([]byte{0, 0, 0, 1})
	e.WriteByte(byte(len(c.issuer)))
	e.Write(c.issuer)
	e.Write(binary.BigEndian.AppendUint64(nil, c.notBefore))
	e.Write(binary.BigEndian.AppendUint64(nil, c.notAfter))
	e.WriteByte(byte(len(c.subject)))
	e.Write(c.subject)
	keyHash := sha256.Sum256(c.spki)
	e.Write(keyHash[:])
	return e.Bytes()
}

func hashNode(left, right []byte) []byte {
	h := sha256.Sum256(append(append([]byte{1}, left...), right...))
	return h[:]
}

func validSubtree(start, end uint64) bool {
	ceil := uint64(1)
	for ceil < end-start {
		ceil <<= 1
	}
	return start <= end && start%ceil == 0
}

// evaluate follows Section 4.3.2: the subtree hash that the inclusion proof yields for the entry at index.
func evaluate(index uint64, entryHash []byte, start, end uint64, proof [][]byte) ([]byte, error) {
	if !validSubtree(start, end) || index < start || index >= end {
		return nil, errors.New("the index is outside the proof's subtree")
	}
	fn, sn, r := index-start, end-start-1, entryHash
	for _, p := range proof {
		if sn == 0 {
			return nil, errors.New("the inclusion proof is too long")
		}
		if fn&1 == 1 || fn == sn {
			r = hashNode(p, r)
			for fn&1 == 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = hashNode(r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 {
		return nil, errors.New("the inclusion proof is too short")
	}
	return r, nil
}

func fileLines(variable string) ([][]string, error) {
	f, err := os.Open(os.Getenv(variable))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines [][]string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if fields := strings.Fields(scanner.Text()); len(fields) > 0 {
			lines = append(lines, fields)
		}
	}
	return lines, scanner.Err()
}

func loadLandmarks() ([]landmark, error) {
	lines, err := fileLines("MTC_LANDMARKS")
	if err != nil {
		return nil, err
	}
	var out []landmark
	for _, l := range lines {
		if len(l) != 4 {
			return nil, errors.New("malformed MTC_LANDMARKS line")
		}
		var nums [3]uint64
		for i := range nums {
			if nums[i], err = strconv.ParseUint(l[i], 10, 64); err != nil {
				return nil, err
			}
		}
		out = append(out, landmark{log: nums[0], start: nums[1], end: nums[2], hash: l[3]})
	}
	return out, nil
}

func trustedSubtree(logNumber, start, end uint64, root []byte) (bool, error) {
	landmarks, err := loadLandmarks()
	if err != nil {
		return false, err
	}
	for _, l := range landmarks {
		if l.log == logNumber && l.start == start && l.end == end {
			want, err := hex.DecodeString(l.hash)
			return err == nil && bytes.Equal(want, root), nil
		}
	}
	return false, nil // not a listed landmark subtree
}

func revoked(serial uint64) (bool, error) {
	lines, err := fileLines("MTC_REVOKED")
	if err != nil {
		return false, err
	}
	s := new(big.Int).SetUint64(serial)
	for _, l := range lines {
		first, ok1 := new(big.Int).SetString(l[0], 10)
		end, ok2 := new(big.Int).SetString(l[len(l)-1], 10)
		if len(l) != 2 || !ok1 || !ok2 {
			return false, errors.New("malformed MTC_REVOKED line")
		}
		if first.Cmp(s) <= 0 && s.Cmp(end) < 0 {
			return true, nil
		}
	}
	return false, nil
}

func hostnameMatches(subject, hostname string) bool {
	subject, hostname = strings.ToLower(subject), strings.ToLower(hostname)
	if strings.HasPrefix(subject, "*.") {
		label, rest, found := strings.Cut(hostname, ".")
		return found && label != "" && rest == subject[2:] && !strings.Contains(rest, "*")
	}
	return !strings.Contains(subject, "*") && subject == hostname
}

func verify(certificate []byte, hostname string, now int64) ([]byte, error) {
	c, err := parseCertificate(certificate)
	if err != nil {
		return nil, err
	}
	if string(c.issuer) != os.Getenv("MTC_CA_ID") {
		return nil, errors.New("certificate from another CA")
	}
	if isRevoked, err := revoked(c.serial); err != nil || isRevoked {
		return nil, errors.New("certificate revoked")
	}
	logNumber, index := c.serial>>indexBits, c.serial&(1<<indexBits-1)
	if logNumber == 0 {
		return nil, errors.New("log number 0 is invalid")
	}
	var proof [][]byte
	for i := 0; i < len(c.proof); i += sha256.Size {
		proof = append(proof, c.proof[i:i+sha256.Size])
	}
	entryHash := sha256.Sum256(append([]byte{0}, logEntry(c)...))
	root, err := evaluate(index, entryHash[:], c.start, c.end, proof)
	if err != nil {
		return nil, err
	}
	if ok, err := trustedSubtree(logNumber, c.start, c.end, root); err != nil || !ok {
		return nil, errors.New("the inclusion proof does not lead to a trusted landmark subtree")
	}
	if now < 0 || uint64(now) < c.notBefore || uint64(now) > c.notAfter {
		return nil, errors.New("certificate not valid at this time")
	}
	if !hostnameMatches(string(c.subject), hostname) {
		return nil, errors.New("certificate is for another name")
	}
	return c.spki, nil
}

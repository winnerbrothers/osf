// Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·
// PCT WO 2025/127469 A1, KR 10-2725544 B1

package osf

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

const (
	fileMagic = "OSFFILE\n"
	fileChunk = 1 << 16
)

// EncryptFile encrypts a file of any size with constant memory.
func EncryptFile(key *Key, source, target string) error {
	return transform(source, target, func(dst io.Writer, src io.Reader) error { return EncryptStream(key, dst, src) })
}

// DecryptFile decrypts what EncryptFile of any language wrote. The target appears only if the whole file is authentic.
func DecryptFile(key *Key, source, target string) error {
	return transform(source, target, func(dst io.Writer, src io.Reader) error { return DecryptStream(key, dst, src) })
}

// EncryptStream reads src to its end.
func EncryptStream(key *Key, dst io.Writer, src io.Reader) error {
	head := append(binary.BigEndian.AppendUint64([]byte(fileMagic), uint64(nowMs())), random(16)...)
	if _, err := dst.Write(head); err != nil {
		return err
	}
	c := gcm(fileKey(key, head))
	return chunks(dst, src, fileChunk, func(iv, b []byte) ([]byte, error) { return c.Seal(b[:0], iv, b, head), nil })
}

// DecryptStream writes only authentic data, but only a nil error proves that the data is complete.
func DecryptStream(key *Key, dst io.Writer, src io.Reader) error {
	head := make([]byte, 32)
	n, err := readFull(src, head)
	if err != nil {
		return err
	}
	if n != 32 || string(head[:8]) != fileMagic || binary.BigEndian.Uint64(head[8:]) >= 1<<53 {
		return &Rejected{"not an OSF file"}
	}
	k := fileKey(key, head)
	return chunks(dst, src, fileChunk+16, func(iv, b []byte) ([]byte, error) {
		return unseal(k, iv, b, head, "wrong key, altered or truncated file")
	})
}

func fileKey(key *Key, head []byte) []byte {
	return mac(key.stateKey(int64(binary.BigEndian.Uint64(head[8:]))), "OSF|file|"+hex.EncodeToString(head[16:]))
}

// chunks passes src to do in chunks of size bytes; the iv has the number of the chunk and tells whether it is the last one.
func chunks(dst io.Writer, src io.Reader, size int, do func(iv, b []byte) ([]byte, error)) error {
	cur, next := make([]byte, size, size+16), make([]byte, size, size+16)
	n, err := readFull(src, cur)
	for i := uint64(0); err == nil; i++ {
		more := 0
		if n == size {
			if more, err = readFull(src, next); err != nil {
				break
			}
		}
		iv := append(binary.BigEndian.AppendUint64(make([]byte, 3, 12), i), 0)
		if more == 0 {
			iv[11] = 1
		}
		out, derr := do(iv, cur[:n])
		if derr != nil {
			return derr
		}
		if _, err = dst.Write(out); err != nil || more == 0 {
			break
		}
		cur, next, n = next[:size], cur[:size], more
	}
	return err
}

// transform writes to a temporary file and renames it, so that a failure never leaves partial output.
func transform(source, target string, do func(io.Writer, io.Reader) error) (err error) {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(target), ".osf-")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name()) // fails after the rename, as it should
	if err = do(out, in); err == nil {
		err = out.Sync() // the caller may delete the source next
	}
	in.Close() // Windows does not replace an open file, and source may be target
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(out.Name(), target)
}

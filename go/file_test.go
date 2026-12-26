package osf

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestFiles(t *testing.T) {
	k, dir := NewKey(), t.TempDir()
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	for _, n := range []int{0, 1, fileChunk - 1, fileChunk, fileChunk + 1, 3 * fileChunk, 200_001} {
		data := random(n)
		check(t, os.WriteFile(a, data, 0o600) == nil && EncryptFile(k, a, b) == nil && DecryptFile(k, b, c) == nil, "file %d", n)
		box := must(os.ReadFile(b))
		check(t, bytes.Equal(must(os.ReadFile(c)), data) && len(box) == 32+n+16*max(1, (n+fileChunk-1)/fileChunk), "content %d", n)
		os.Remove(c)
		flip := bytes.Clone(box)
		flip[len(flip)-1] ^= 1
		swapped := append(bytes.Clone(box[:32]), box...)
		for i, bad := range [][]byte{box[:len(box)-1], flip, append(bytes.Clone(box), 0), box[:32], box[:31], swapped, nil} {
			check(t, os.WriteFile(b, bad, 0o600) == nil && Reason(DecryptFile(k, b, c)) != "", "damaged %d %d", n, i)
			_, err := os.Stat(c)
			check(t, os.IsNotExist(err), "a target was left: %d %d", n, i)
		}
		if n > fileChunk {
			check(t, DecryptStream(k, io.Discard, bytes.NewReader(box[:32+fileChunk+16])) != nil, "cut between chunks %d", n)
		}
		check(t, DecryptStream(NewKey(), io.Discard, bytes.NewReader(box)) != nil, "wrong key")
		var out bytes.Buffer
		check(t, DecryptStream(k, &out, iotest.HalfReader(bytes.NewReader(box))) == nil && bytes.Equal(out.Bytes(), data), "short reads %d", n)
	}
	check(t, EncryptFile(k, a, a) == nil && DecryptFile(k, a, a) == nil && len(must(os.ReadFile(a))) == 200_001, "in place")
	files := must(os.ReadDir(dir))
	check(t, len(files) == 2, "temporary files were left: %v", files)
	check(t, EncryptFile(k, filepath.Join(dir, "none"), c) != nil, "missing source")
	check(t, EncryptStream(k, io.Discard, io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(io.ErrUnexpectedEOF))) == io.ErrUnexpectedEOF, "cut input")
}

// interop/files.py with this library as one more language.
func TestInteropFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("nothing concurrent here")
	}
	t.Parallel()
	c := command(t, "python", "../interop", "files", "go", must(os.Executable()))
	out, err := c.CombinedOutput()
	check(t, err == nil, "%v\n%s", err, out)
	t.Logf("%s", out)
}

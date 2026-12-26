package osf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const eight = 8 * time.Hour

// visit packs nothing: it holds a meeting about the file and returns a function that reads a piece.
func visit(t *testing.T, k, vk *Key, p *StoragePlanet, file []byte, who string) (func(int64) ([]byte, error), *Visitor, *Meeting, error) {
	t.Helper()
	v := must(OpenVisitor(bytes.NewReader(file), int64(len(file))))
	b, a := must(v.Meeting(vk, who, "이순신")), must(p.Meeting(k, "이순신"))
	_, err := converse(b, a)
	return func(i int64) ([]byte, error) {
		q, err := v.Ask(b, i)
		if err != nil {
			return nil, err
		}
		r, err := p.Answer(a, q)
		if err != nil {
			return nil, err
		}
		return v.Read(b, i, r)
	}, v, a, err
}

func packed(p *StoragePlanet, data []byte) []byte {
	var out bytes.Buffer
	if n := must(p.Pack(&out, iotest.HalfReader(bytes.NewReader(data)))); n != int64(len(data)) {
		panic(n)
	}
	return out.Bytes()
}

func TestStorage(t *testing.T) {
	k := NewKey()
	for _, size := range []int{0, 1, pieceSize - 1, pieceSize, pieceSize + 1, 2 * pieceSize, 2*pieceSize + 1234} {
		data := random(size)
		p := must(NewStoragePlanet(int64(size), eight, "ET"))
		file := packed(p, data)
		read, v, _, err := visit(t, k, k, p, file, "ET")
		check(t, err == nil && bytes.Equal(v.ID(), p.ID()) && v.Pieces() == int64(max(1, (size+pieceSize-1)/pieceSize)), "size %d: %v, %d pieces", size, err, v.Pieces())
		var all []byte
		for i := range v.Pieces() {
			all = append(all, must(read(i))...)
		}
		check(t, bytes.Equal(all, data), "size %d: other data", size)
		check(t, bytes.Equal(must(read(0)), data[:min(size, pieceSize)]), "a piece twice")
		for _, i := range []int64{-1, v.Pieces()} {
			_, err := read(i)
			check(t, err != nil, "piece %d", i)
		}
	}
}

func TestStorageOnlyTheRecipient(t *testing.T) {
	k, data := NewKey(), random(3000)
	p := must(NewStoragePlanet(3000, eight, "ET"))
	file := packed(p, data)
	_, _, _, err := visit(t, k, k, p, file, "김좌진")
	rejected(t, err, "wrong suite or identity", "another name")
	_, _, _, err = visit(t, k, NewKey(), p, file, "ET")
	rejected(t, err, "request not authentic", "another key")

	// The file, and so the id, may be public: another partner of the owner must not get the keys, nor an answer about another planet.
	other := must(NewStoragePlanet(1, eight, "ET"))
	for _, c := range []struct {
		who, act string
		id       []byte
		ask      []byte
	}{{"김좌진", StorageAct, p.id, make([]byte, 8)}, {"ET", "열기", p.id, make([]byte, 8)}, {"ET", StorageAct, other.id, make([]byte, 8)}, {"ET", StorageAct, p.id, make([]byte, 7)}} {
		b, a := meet(t, k, c.who, "이순신", c.act, string(c.id), nil)
		_, err := p.Answer(a, must(b.Say(c.ask)))
		rejected(t, err, "malformed", c.who+" "+c.act)
		check(t, !a.Alive(), "the meeting goes on")
	}
	b, a := meet(t, k, "ET", "이순신", StorageAct, string(p.id), nil)
	b.Say(nil)
	msg := must(b.Say(make([]byte, 8)))
	_, err = p.Answer(a, bytes.Repeat([]byte{7}, 60))
	check(t, Reason(err) != "" && a.Alive(), "garbage: %v", err)
	check(t, len(must(b.Hear(must(p.Answer(a, msg))))) == 32, "the recipient gets a key")
}

func TestStorageEnd(t *testing.T) {
	k, data := NewKey(), random(2*pieceSize)
	p := must(NewStoragePlanet(int64(len(data)), eight, "ET"))
	file := packed(p, data)
	read, _, a, _ := visit(t, k, k, p, file, "ET")
	must(read(0))
	text := must(p.Save(k))
	real := p.born
	p.born -= p.life - 1000
	must(read(1))
	p.born -= 1000
	seed := p.seed
	_, err := read(1)
	rejected(t, err, "the planet is gone", "after its life")
	check(t, !a.Alive() && p.seed == nil && bytes.Equal(seed, make([]byte, 32)), "something is left")
	p.born = real
	check(t, !p.Alive(), "turning the clock back does not help")
	_, err = p.Save(k)
	rejected(t, err, "the planet is gone", "saved after the end")

	q := must(LoadStoragePlanet(k, text))
	read, _, _, _ = visit(t, k, k, q, file, "ET")
	check(t, bytes.Equal(must(read(1)), data[pieceSize:]) && q.Size() == p.size && q.Recipient() == "ET" && q.Ends().Equal(p.Ends()), "saved and loaded")
	_, err = q.Pack(io.Discard, bytes.NewReader(data))
	check(t, err != nil, "loaded twice")
	_, err = LoadStoragePlanet(NewKey(), text)
	check(t, Reason(err) != "", "loaded with another key")
	for _, s := range []string{`[]`, `{}`, `[1,1,"ET",1,"00","00",true]`, `[1,2,3,4,5,6,7]`} {
		_, err = LoadStoragePlanet(k, EncryptAAD(k, []byte(s), "storage-planet"))
		rejected(t, err, "malformed", s)
	}
	q.End()
	_, err = read(1)
	rejected(t, err, "the planet is gone", "ended early")

	q = must(NewStoragePlanet(1, time.Minute, "ET"))
	q.start = q.start.Add(-time.Minute) // the clock was set back during its life
	check(t, !q.Alive(), "a planet that lives longer")
	q = must(NewStoragePlanet(1, time.Minute, "ET"))
	packed(q, []byte{1})
	q.born += 5000 // the clock was set back
	check(t, !q.Alive(), "a planet from the future")
}

func TestStorageDamaged(t *testing.T) {
	k, data := NewKey(), random(2*pieceSize+5)
	p := must(NewStoragePlanet(int64(len(data)), eight, "ET"))
	file := packed(p, data)
	const why = "wrong key, altered or truncated file"
	bad := slices.Clone(file)
	bad[100] ^= 1
	swapped := slices.Concat(file[:24], file[24+sealedSize:24+2*sealedSize], file[24:24+sealedSize], file[24+2*sealedSize:])
	for _, c := range []struct {
		what  string
		file  []byte
		piece int64
	}{{"altered", bad, 0}, {"cut after a piece", file[:24+2*sealedSize], 1}, {"cut inside a piece", file[:len(file)-1], 2}, {"longer", append(slices.Clone(file), 0), 2},
		{"order", swapped, 0}, {"only the head", file[:24], 0}} {
		read, _, _, err := visit(t, k, k, p, c.file, "ET")
		check(t, err == nil, "%s: %v", c.what, err)
		_, err = read(c.piece)
		rejected(t, err, why, c.what)
	}
	for _, f := range [][]byte{nil, file[:23], slices.Concat([]byte("OSFFILE\n"), file[8:])} {
		_, err := OpenVisitor(bytes.NewReader(f), int64(len(f)))
		rejected(t, err, "not a storage planet", "format")
	}
}

func TestStorageLoadedOnce(t *testing.T) {
	for _, c := range []struct {
		size int64
		life time.Duration
		to   string
	}{{-1, eight, "ET"}, {1, 0, "ET"}, {1, time.Microsecond, "ET"}, {1, eight, ""}, {1, eight, "a|b"}, {1, eight, "\xff"}, {1 << 53, eight, "ET"}} {
		_, err := NewStoragePlanet(c.size, c.life, c.to)
		check(t, err != nil, "%v", c)
	}
	p := must(NewStoragePlanet(10, eight, "ET"))
	_, err := p.Save(NewKey())
	check(t, err != nil, "saved before it was loaded")
	_, err = p.Pack(io.Discard, bytes.NewReader(make([]byte, 11)))
	check(t, err != nil && err.Error() == "osf: the planet is too small for this data", "%v", err)
	_, err = p.Pack(io.Discard, bytes.NewReader(nil))
	check(t, err != nil && err.Error() == "osf: the planet is already loaded", "%v", err)
	boom := errors.New("boom")
	_, err = must(NewStoragePlanet(10, eight, "ET")).Pack(io.Discard, iotest.ErrReader(boom))
	check(t, errors.Is(err, boom), "read error: %v", err)
	// a broken connection is not the end of the data
	_, err = must(NewStoragePlanet(10, eight, "ET")).Pack(io.Discard, io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(io.ErrUnexpectedEOF)))
	check(t, errors.Is(err, io.ErrUnexpectedEOF), "cut input: %v", err)
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		check(t, fmt.Sprintf(f, p) == fmt.Sprintf("StoragePlanet(%x)", p.id), "printed with %s", f)
	}
}

func TestSpace(t *testing.T) {
	s := NewSpace(100)
	p := must(s.Create(60, eight, "ET"))
	_, err := s.Create(41, eight, "ET")
	check(t, err != nil && s.Free() == 40, "more than the space: %v", err)
	must(s.Create(40, eight, "ET"))
	p.End()
	check(t, s.Free() == 60, "%d free", s.Free())
	r := must(NewStoragePlanet(1e14, eight, "ET")).Radius()
	check(t, r > 28793 && r < 28795, "radius %v", r)
}

// interop/storage.py with this library as one more language.
func TestInteropStorage(t *testing.T) {
	if testing.Short() {
		t.Skip("nothing concurrent here")
	}
	t.Parallel()
	c := command(t, "python", "../interop", "storage", "go", must(os.Executable()))
	out, err := c.CombinedOutput()
	check(t, err == nil, "%v\n%s", err, out)
	t.Logf("%s", out)
}

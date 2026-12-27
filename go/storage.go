// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

package osf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"
)

// StorageAct is the act of a meeting in which the recipient of a [StoragePlanet] asks for the keys (spec section 11).
const StorageAct = "osf.storage"

const (
	pieceSize    = 1 << 20
	sealedSize   = pieceSize + 16
	storageMagic = "OSFSTOR\n"
	storageHead  = int64(len(storageMagic) + 16)
)

// StoragePlanet is a planet as large as the data it carries, with a limited life (spec section 11). Its owner keeps it.
//
// The data is encrypted piece by piece and may be copied anywhere. The keys of the pieces come only from the planet; the
// recipient asks for them in a [Meeting]. When the life ends they cannot be made any more. What the recipient has read before
// the end stays with the recipient. The methods are safe for concurrent use. Do not copy the struct: two copies could be loaded
// with different data under the same keys.
type StoragePlanet struct {
	size      int64
	life      int64 // milliseconds
	recipient string
	born      int64
	id        []byte
	start     time.Time     // creation or loading, and the life left then: on the monotonic clock, so that
	left      time.Duration // setting the clock back does not add to the life

	mu     sync.Mutex
	seed   []byte // nil after the end
	packed bool
}

// NewStoragePlanet makes a planet that can carry size bytes and lives for the given time from now.
func NewStoragePlanet(size int64, life time.Duration, recipient string) (*StoragePlanet, error) {
	if size < 0 || size >= 1<<53 || life < time.Millisecond || !validID(recipient) {
		return nil, errors.New("osf: bad size, life or recipient")
	}
	return &StoragePlanet{size: size, life: life.Milliseconds(), recipient: recipient, born: nowMs(), start: time.Now(), left: life, id: random(16), seed: random(32)}, nil
}

// Size is the most the planet can carry, in bytes.
func (p *StoragePlanet) Size() int64 { return p.size }

// Recipient is the only one who gets the keys.
func (p *StoragePlanet) Recipient() string { return p.recipient }

// ID is the public name of the planet. It is also in the packed file.
func (p *StoragePlanet) ID() []byte { return bytes.Clone(p.id) }

// Ends is the end of the planet's life.
func (p *StoragePlanet) Ends() time.Time { return time.UnixMilli(p.born + p.life) }

// Radius is that of a sphere with one unit of volume per byte.
func (p *StoragePlanet) Radius() float64 { return math.Cbrt(3 * float64(p.size) / (4 * math.Pi)) }

// Format prints the public name of the planet, never its secret.
func (p *StoragePlanet) Format(f fmt.State, _ rune) { fmt.Fprintf(f, "StoragePlanet(%x)", p.id) }

// Alive reports whether the planet can still give out keys. A planet that has once ended stays ended.
func (p *StoragePlanet) Alive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.alive()
}

func (p *StoragePlanet) alive() bool {
	if age := nowMs() - p.born; age < -1000 || age >= p.life || time.Since(p.start) >= p.left {
		p.end()
	}
	return p.seed != nil
}

// End ends the life now. Delete every copy made with [StoragePlanet.Save] as well.
func (p *StoragePlanet) End() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.end()
}

func (p *StoragePlanet) end() {
	clear(p.seed)
	p.seed = nil
}

func (p *StoragePlanet) key(i uint64) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.alive() {
		return nil, &Rejected{"the planet is gone"}
	}
	return mac(p.seed, "OSF|storage|", string(p.id), string(binary.BigEndian.AppendUint64(nil, i))), nil
}

// Pack encrypts src into dst and returns the number of bytes read. A planet is loaded once. More than Size bytes do not fit.
func (p *StoragePlanet) Pack(dst io.Writer, src io.Reader) (int64, error) {
	p.mu.Lock()
	packed := p.packed
	p.packed = true
	p.mu.Unlock()
	if packed {
		return 0, errors.New("osf: the planet is already loaded")
	}
	if _, err := dst.Write(append([]byte(storageMagic), p.id...)); err != nil {
		return 0, err
	}
	cur, next := make([]byte, pieceSize, sealedSize), make([]byte, pieceSize, sealedSize)
	n, err := readFull(src, cur)
	total := int64(n)
	for i := uint64(0); err == nil; i++ {
		more := 0
		if n == pieceSize {
			if more, err = readFull(src, next); err != nil {
				break
			}
		}
		if total > p.size {
			return total, errors.New("osf: the planet is too small for this data")
		}
		k, kerr := p.key(i)
		if kerr != nil {
			return total, kerr
		}
		if _, err = dst.Write(gcm(k).Seal(cur[:0], make([]byte, 12), cur[:n], pieceAAD(p.id, i, more == 0))); err != nil || more == 0 {
			break
		}
		cur, next, n = next[:pieceSize], cur[:pieceSize], more
		total += int64(more)
	}
	return total, err
}

// readFull fills b unless the data ends before. An io.ErrUnexpectedEOF of r itself, such as from a broken connection, is an
// error, which io.ReadFull does not tell apart from the end of the data.
func readFull(r io.Reader, b []byte) (n int, err error) {
	for n < len(b) && err == nil {
		var m int
		m, err = r.Read(b[n:])
		n += m
	}
	if err == io.EOF {
		err = nil
	}
	return n, err
}

// Meeting is the owner's side of a meeting with the recipient. After it is ready, give every message to [StoragePlanet.Answer].
func (p *StoragePlanet) Meeting(key *Key, me string) (*Meeting, error) {
	return AcceptMeeting(key, me, p.recipient, []string{StorageAct})
}

// Answer returns the key of the piece the recipient asked for in meeting m. When the planet has ended, the answer is the last
// message of the meeting and carries no key.
func (p *StoragePlanet) Answer(m *Meeting, msg []byte) ([]byte, error) {
	q, err := m.Hear(msg)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	ours := m.act == StorageAct && bytes.Equal(m.data, p.id) && m.link != nil && m.link.peer == p.recipient
	m.mu.Unlock()
	if !ours || len(q) != 8 {
		m.End()
		return nil, errMalformed
	}
	k, err := p.key(binary.BigEndian.Uint64(q))
	if err != nil {
		return m.Finish(nil)
	}
	return m.Say(k)
}

// Save returns encrypted text that [LoadStoragePlanet] accepts until the life ends.
func (p *StoragePlanet) Save(key *Key) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.alive() {
		return "", &Rejected{"the planet is gone"}
	}
	if !p.packed { // two copies could be loaded with different data under the same keys
		return "", errors.New("osf: load the planet with Pack before saving it")
	}
	b, err := json.Marshal([]any{p.size, p.life, p.recipient, p.born, hex.EncodeToString(p.id), hex.EncodeToString(p.seed), true})
	if err != nil {
		return "", err
	}
	return EncryptAAD(key, b, "storage-planet"), nil
}

// LoadStoragePlanet reads what [StoragePlanet.Save] or another language's implementation has written.
func LoadStoragePlanet(key *Key, text string) (*StoragePlanet, error) {
	b, err := DecryptAAD(key, text, "storage-planet")
	if err != nil {
		return nil, err
	}
	p, id, seed := &StoragePlanet{packed: true}, "", ""
	f := []any{&p.size, &p.life, &p.recipient, &p.born, &id, &seed, new(bool)}
	if json.Unmarshal(b, &f) != nil || len(f) != 7 {
		return nil, errMalformed
	}
	p.id, err = hex.DecodeString(id)
	if err == nil {
		p.seed, err = hex.DecodeString(seed)
	}
	if err != nil || len(p.id) != 16 || len(p.seed) != 32 {
		return nil, errMalformed
	}
	p.start, p.left = time.Now(), time.Duration(min(p.born+p.life-nowMs(), math.MaxInt64/int64(time.Millisecond)))*time.Millisecond
	if !p.Alive() {
		return nil, &Rejected{"the planet is gone"}
	}
	return p, nil
}

// Visitor is the recipient's side of a [StoragePlanet]. It reads a packed file, one meeting per viewing.
type Visitor struct {
	id     []byte
	pieces int64
	file   io.ReaderAt
}

// OpenVisitor reads the start of a packed file of the given size.
func OpenVisitor(file io.ReaderAt, size int64) (*Visitor, error) {
	head := make([]byte, storageHead)
	if size < storageHead {
		return nil, &Rejected{"not a storage planet"}
	}
	if n, err := file.ReadAt(head, 0); n < len(head) {
		return nil, err
	}
	if !strings.HasPrefix(string(head), storageMagic) {
		return nil, &Rejected{"not a storage planet"}
	}
	return &Visitor{head[len(storageMagic):], max(1, (size-storageHead+sealedSize-1)/sealedSize), file}, nil
}

// ID is the public name of the planet the file belongs to.
func (v *Visitor) ID() []byte { return bytes.Clone(v.id) }

// Pieces is the number of pieces in the file. Every piece but the last has 1 MiB of data.
func (v *Visitor) Pieces() int64 { return v.pieces }

// Meeting is the recipient's side of a meeting with the owner.
func (v *Visitor) Meeting(key *Key, me, owner string) (*Meeting, error) {
	return RequestMeeting(key, me, owner, StorageAct, v.id)
}

// Ask returns the message that asks for piece i, counted from 0.
func (v *Visitor) Ask(m *Meeting, i int64) ([]byte, error) {
	if i < 0 || i >= v.pieces {
		return nil, errors.New("osf: no such piece")
	}
	return m.Say(binary.BigEndian.AppendUint64(nil, uint64(i)))
}

// Read returns the data of piece i, given the owner's reply to [Visitor.Ask].
func (v *Visitor) Read(m *Meeting, i int64, reply []byte) ([]byte, error) {
	if i < 0 || i >= v.pieces {
		return nil, errors.New("osf: no such piece")
	}
	k, err := m.Hear(reply)
	if err != nil {
		return nil, err
	}
	if len(k) != 32 {
		return nil, &Rejected{"the planet is gone"}
	}
	ct := make([]byte, sealedSize)
	n, err := v.file.ReadAt(ct, storageHead+i*sealedSize)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return unseal(k, make([]byte, 12), ct[:n], pieceAAD(v.id, uint64(i), i == v.pieces-1), "wrong key, altered or truncated file")
}

func pieceAAD(id []byte, i uint64, last bool) []byte {
	b := binary.BigEndian.AppendUint64(bytes.Clone(id), i)
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

// Space is the storage one owner has. Planets take part of it and give it back when they end.
type Space struct {
	capacity int64
	mu       sync.Mutex
	planets  []*StoragePlanet
}

// NewSpace returns a space of capacity bytes.
func NewSpace(capacity int64) *Space { return &Space{capacity: capacity} }

// Free is the number of bytes that no living planet has taken.
func (s *Space) Free() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.free()
}

func (s *Space) free() int64 {
	free, living := s.capacity, s.planets[:0]
	for _, p := range s.planets {
		if p.Alive() {
			free, living = free-p.size, append(living, p)
		}
	}
	clear(s.planets[len(living):])
	s.planets = living
	return free
}

// Create makes a planet in this space.
func (s *Space) Create(size int64, life time.Duration, recipient string) (*StoragePlanet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if size > s.free() {
		return nil, errors.New("osf: not enough space left")
	}
	p, err := NewStoragePlanet(size, life, recipient)
	if err == nil {
		s.planets = append(s.planets, p)
	}
	return p, err
}

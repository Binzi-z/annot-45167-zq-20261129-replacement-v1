package fixture

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
)

// EntryKey identifies a logical credential slot: an ordinal plus its purpose
// and queue generation. Two records with the same ordinal but a different
// purpose or queue are distinct slots and are never pooled.
type EntryKey struct {
	Index   uint64
	Purpose Purpose
	Queue   QueueEra
}

func (k EntryKey) Less(o EntryKey) bool {
	if k.Index != o.Index {
		return k.Index < o.Index
	}
	if k.Purpose != o.Purpose {
		return k.Purpose < o.Purpose
	}
	return k.Queue < o.Queue
}

func (k EntryKey) String() string {
	return fmt.Sprintf("#%d/%s@q%d", k.Index, k.Purpose, k.Queue)
}

// Tier returns the tier implied by a key.
func (k EntryKey) Tier() Tier { return Tier{Purpose: k.Purpose, Queue: k.Queue} }

// summarizeSites renders the synthesized directory deterministically.
func summarizeSites(w *World) []SiteSummary {
	var out []SiteSummary
	for _, s := range w.Directory.SortedSites() {
		var sigs []string
		for _, e := range w.Directory.EraList() {
			if st, ok := s.Signatures[e]; ok {
				sigs = append(sigs, fmt.Sprintf("era%d=%s", e, st))
			}
		}
		out = append(out, SiteSummary{
			ID:             s.ID,
			Retained:       s.Retained,
			CompressedOnly: s.CompressedOnly,
			Signatures:     sigs,
		})
	}
	return out
}

// VersionID identifies one concrete issued version of a slot. Reissues of the
// same slot share the key but differ in era/site/serial.
type VersionID struct {
	Key    EntryKey
	Era    Era
	Site   string
	Serial uint64
}

// Less orders versions deterministically.
func (v VersionID) Less(o VersionID) bool {
	if v.Key != o.Key {
		return v.Key.Less(o.Key)
	}
	if v.Era != o.Era {
		return v.Era < o.Era
	}
	if v.Site != o.Site {
		return v.Site < o.Site
	}
	return v.Serial < o.Serial
}

func (v VersionID) String() string {
	return fmt.Sprintf("%s/era%d/%s/%d", v.Key, v.Era, v.Site, v.Serial)
}

// VersionIDOf returns the version identity of an issued entry.
func (e Entry) VersionID() VersionID {
	return VersionID{Key: e.Key(), Era: e.Era, Site: e.Site, Serial: e.Serial}
}

// Key returns the logical slot of an entry.
func (e Entry) Key() EntryKey {
	return EntryKey{Index: e.Index, Purpose: e.Tier.Purpose, Queue: e.Tier.Queue}
}

// VersionID returns the exact version pinned by a consumed credential.
func (c ConsumedVersion) VersionID() VersionID {
	return VersionID{Key: c.Key, Era: c.Era, Site: c.Site, Serial: c.Serial}
}

func hashLeaf(e Entry) [32]byte {
	h := sha256.New()
	h.Write([]byte("credential-leaf-v1"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], e.Index)
	h.Write(buf[:])
	writeString(h, string(e.Tier.Purpose))
	binary.BigEndian.PutUint64(buf[:], uint64(e.Tier.Queue))
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(e.Era))
	h.Write(buf[:])
	writeString(h, e.Site)
	binary.BigEndian.PutUint64(buf[:], e.Serial)
	h.Write(buf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// CredentialHash is the commitment hash of one issued credential version.
func CredentialHash(e Entry) [32]byte { return hashLeaf(e) }

// VersionOf pins an issued entry into the exact version a terminal consumed.
func VersionOf(e Entry) ConsumedVersion {
	return ConsumedVersion{
		Key:    e.Key(),
		Era:    e.Era,
		Site:   e.Site,
		Serial: e.Serial,
		Hash:   hashLeaf(e),
	}
}

func hashNode(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func emptyLeafHash() [32]byte {
	return sha256.Sum256([]byte("credential-empty-leaf-v1"))
}

type byteWriter interface{ Write([]byte) (int, error) }

func writeString(w byteWriter, s string) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(len(s)))
	w.Write(buf[:])
	w.Write([]byte(s))
}

// ProofStep is one ancestor sibling in an inclusion or absence proof.
type ProofStep struct {
	Sibling [32]byte
	Left    bool // true when the sibling is on the left
}

// MerkleProof proves inclusion of one version in the signed root.
type MerkleProof struct {
	LeafHash [32]byte
	Steps    []ProofStep
}

// Verify recomputes the root from the leaf hash and compares it.
func (p MerkleProof) Verify(root [32]byte) bool {
	cur := p.LeafHash
	for _, st := range p.Steps {
		if st.Left {
			cur = hashNode(st.Sibling, cur)
		} else {
			cur = hashNode(cur, st.Sibling)
		}
	}
	return cur == root
}

// Ancestors renders the sibling path as hex for reporting.
func (p MerkleProof) Ancestors() []string {
	out := make([]string, len(p.Steps))
	for i, st := range p.Steps {
		side := "R"
		if st.Left {
			side = "L"
		}
		out[i] = fmt.Sprintf("%d:%s:%s", i, side, hex.EncodeToString(st.Sibling[:]))
	}
	return out
}

// MerkleTree is a padded binary commitment tree over every issued version. A
// terminal that consumed an older version can therefore still prove that exact
// version's leaf and ancestor path.
type MerkleTree struct {
	Entries []Entry
	levels  [][][32]byte
	pos     map[VersionID]int
	Root    [32]byte
}

// BuildMerkleTree sorts versions by VersionID and commits to them.
func BuildMerkleTree(entries []Entry) *MerkleTree {
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].VersionID().Less(sorted[j].VersionID())
	})
	t := &MerkleTree{Entries: sorted, pos: make(map[VersionID]int, len(sorted))}
	for i, e := range sorted {
		if _, dup := t.pos[e.VersionID()]; !dup {
			t.pos[e.VersionID()] = i
		}
	}
	size := 1
	for size < len(sorted) {
		size <<= 1
	}
	level := make([][32]byte, size)
	empty := emptyLeafHash()
	for i := range level {
		level[i] = empty
	}
	for i, e := range sorted {
		level[i] = hashLeaf(e)
	}
	t.levels = [][][32]byte{level}
	for len(level) > 1 {
		next := make([][32]byte, len(level)/2)
		for i := range next {
			next[i] = hashNode(level[2*i], level[2*i+1])
		}
		t.levels = append(t.levels, next)
		level = next
	}
	t.Root = level[0]
	return t
}

// Prove returns an inclusion proof for the exact version, if present.
func (t *MerkleTree) Prove(id VersionID) (MerkleProof, bool) {
	idx, ok := t.pos[id]
	if !ok {
		return MerkleProof{}, false
	}
	p := MerkleProof{LeafHash: t.levels[0][idx]}
	cur := idx
	for l := 0; l < len(t.levels)-1; l++ {
		sib := cur ^ 1
		p.Steps = append(p.Steps, ProofStep{Sibling: t.levels[l][sib], Left: cur&1 == 1})
		cur >>= 1
	}
	return p, true
}

// RootHex renders the signed root for reporting.
func (t *MerkleTree) RootHex() string { return hex.EncodeToString(t.Root[:]) }

// AbsenceProof demonstrates that no issued version matches a version identity
// using the adjacent versions' inclusion proofs and their ordering.
type AbsenceProof struct {
	ID          VersionID
	Predecessor *Entry
	PredProof   *MerkleProof
	Successor   *Entry
	SuccProof   *MerkleProof
	Root        [32]byte
}

// Verify checks the ordering bracket and both inclusion proofs.
func (a AbsenceProof) Verify(root [32]byte) bool {
	if a.Root != root {
		return false
	}
	if a.Predecessor != nil {
		if !a.Predecessor.VersionID().Less(a.ID) || a.PredProof == nil || !a.PredProof.Verify(root) {
			return false
		}
	}
	if a.Successor != nil {
		if !a.ID.Less(a.Successor.VersionID()) || a.SuccProof == nil || !a.SuccProof.Verify(root) {
			return false
		}
	}
	return true
}

// ProveAbsence finds the sorted insertion point of a version identity and
// returns an authenticated absence witness.
func (t *MerkleTree) ProveAbsence(id VersionID) (AbsenceProof, bool) {
	if _, ok := t.pos[id]; ok {
		return AbsenceProof{}, false
	}
	i := sort.Search(len(t.Entries), func(i int) bool { return id.Less(t.Entries[i].VersionID()) })
	ap := AbsenceProof{ID: id, Root: t.Root}
	if i > 0 {
		e := t.Entries[i-1]
		if p, ok := t.Prove(e.VersionID()); ok {
			ap.Predecessor = &e
			ap.PredProof = &p
		}
	}
	if i < len(t.Entries) {
		e := t.Entries[i]
		if p, ok := t.Prove(e.VersionID()); ok {
			ap.Successor = &e
			ap.SuccProof = &p
		}
	}
	return ap, true
}

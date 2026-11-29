package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
)

// SiteKeys holds the synthesized signing identities of the two sites. The
// offline terminal trusts only these public keys; every directory entry and
// every era seal is checked against them with the standard library.
type SiteKeys struct {
	Offline ed25519.PublicKey
	Upload  ed25519.PublicKey
}

// SynthKeys derives deterministic key material from a seed string, so the
// whole audit is reproducible without touching the filesystem.
func SynthKeys(seed string) SiteKeys {
	mk := func(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
		h := sha256.Sum256([]byte(seed + "/" + label))
		priv := ed25519.NewKeyFromSeed(h[:])
		return priv.Public().(ed25519.PublicKey), priv
	}
	offPub, _ := mk("offline")
	upPub, _ := mk("upload")
	return SiteKeys{Offline: offPub, Upload: upPub}
}

// SynthPrivate derives the deterministic private key for a site label.
func SynthPrivate(seed, label string) ed25519.PrivateKey {
	h := sha256.Sum256([]byte(seed + "/" + label))
	return ed25519.NewKeyFromSeed(h[:])
}

// EraSeal is the signed commitment of one era. Prev chains to the previous
// seal, so a dropped or reordered era changes every later commitment.
type EraSeal struct {
	Era      int    `json:"era"`
	PrevHex  string `json:"prev_hex"`
	CountHex string `json:"count_hex"`
	SigHex   string `json:"sig_hex"`
}

// SealEras builds and signs the era chain. Each seal commits to the era
// sequence number, the previous seal, and the number of artifacts sealed in
// that era (which is why even empty eras are observable).
func SealEras(eras []Era, artifactsPerEra []int, priv ed25519.PrivateKey) ([]EraSeal, error) {
	if len(artifactsPerEra) != len(eras) {
		return nil, fmt.Errorf("audit: artifact count length %d != era count %d", len(artifactsPerEra), len(eras))
	}
	seals := make([]EraSeal, len(eras))
	prev := ""
	for i := range eras {
		seal := EraSeal{
			Era:      i,
			PrevHex:  prev,
			CountHex: hex.EncodeToString([]byte(strconv.Itoa(artifactsPerEra[i]))),
		}
		msg := sealMessage(i, prev, artifactsPerEra[i])
		seal.SigHex = hex.EncodeToString(ed25519.Sign(priv, msg))
		seals[i] = seal
		prev = sealDigest(seal)
	}
	return seals, nil
}

func sealMessage(era int, prevHex string, count int) []byte {
	return []byte(fmt.Sprintf("era=%d|prev=%s|count=%d", era, prevHex, count))
}

func sealDigest(s EraSeal) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s", s.Era, s.PrevHex, s.CountHex, s.SigHex)))
	return hex.EncodeToString(h[:])
}

// VerifySeals re-checks the era chain against the trusted public key and
// returns the index of the first broken era, or -1 when every seal verifies
// and the Prev links are contiguous.
func VerifySeals(seals []EraSeal, artifactsPerEra []int, pub ed25519.PublicKey) int {
	prev := ""
	for i, s := range seals {
		if s.Era != i || s.PrevHex != prev {
			return i
		}
		if i >= len(artifactsPerEra) {
			return i
		}
		sig, err := hex.DecodeString(s.SigHex)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return i
		}
		if !ed25519.Verify(pub, sealMessage(i, prev, artifactsPerEra[i]), sig) {
			return i
		}
		prev = sealDigest(s)
	}
	return -1
}

// catalogMessage is the canonical bytes a directory entry signs. It covers
// the synthesized path, size, mode, timestamp, declared signature status and
// source genre, so a terminal auditing offline sees exactly the same view.
func catalogMessage(e CatalogEntry) []byte {
	return []byte(fmt.Sprintf("%s|%d|%s|%d|%s|%s", e.Path, e.Size, e.Mode, e.At, e.Sig, e.Genre))
}

// SignCatalog signs each entry whose Sig is SigVerified, returning the
// path->signature map that VerifyCatalog consumes.
func SignCatalog(entries []CatalogEntry, priv ed25519.PrivateKey) map[string][]byte {
	out := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if e.Sig != SigVerified {
			continue
		}
		out[e.Path] = ed25519.Sign(priv, catalogMessage(e))
	}
	return out
}

// VerifyCatalog checks every synthesized directory entry's signature. A
// verified entry must present a valid signature; bad or missing ones are
// reported by path. The path and time fields are synthetic but signed, so
// the terminal can audit them offline exactly as a real directory.
func VerifyCatalog(entries []CatalogEntry, pub ed25519.PublicKey, sigs map[string][]byte) (bad []string) {
	for _, e := range entries {
		switch e.Sig {
		case SigVerified:
			sig, ok := sigs[e.Path]
			if !ok || !ed25519.Verify(pub, catalogMessage(e), sig) {
				bad = append(bad, e.Path)
			}
		case SigBad, SigMissing:
			bad = append(bad, e.Path)
		}
	}
	return bad
}

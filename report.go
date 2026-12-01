package fixture

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Render writes a deterministic, human-readable audit report.
func Render(w io.Writer, rep *AuditReport) error {
	p := func(format string, args ...interface{}) {
		fmt.Fprintf(w, format+"\n", args...)
	}

	p("world        : %s", rep.WorldName)
	p("snapshot     : %s (era %d, terminal offline consumption)", rep.SnapshotTime, rep.SnapshotEra)
	p("audit time   : %s (era %d)", rep.AuditTime, rep.AuditEra)
	p("session ttl  : %d eras", rep.TTL)
	p("ordinal space: [0,%d)", rep.Limit)
	p("versions     : %d", len(rep.Entries))
	p("signed root  : %s", rep.RootHex)
	p("")

	p("== synthesized directory (times and signature status are synthetic) ==")
	for _, s := range rep.Sites {
		mode := "leaf+range"
		if s.CompressedOnly {
			mode = "compressed-range-only"
		}
		p("site %-12s retain=%-22v mode=%-22s signatures=%s", s.ID, s.Retained, mode, strings.Join(s.Signatures, ","))
	}
	p("")

	p("== issued binary cover segments (as signed) ==")
	for _, seg := range rep.Issued {
		p("tier %-12s era%-3d site %-12s node %s", seg.Tier, seg.Era, seg.Site, formatDyadic(seg.Nodes))
	}
	p("")

	p("== minimal consistent valid coverage ==")
	p("cover    : %s  (%d ordinals)", rep.Cover, rep.Cover.Len())
	p("unproven : %s  (%d ordinals)", rep.Unproven, rep.Unproven.Len())
	p("")

	p("== compressed valid segments (per tier, never merged across tiers) ==")
	if len(rep.Segments) == 0 {
		p("(none)")
	}
	for _, seg := range rep.Segments {
		p("tier %-12s coverage %-14s nodes %s", seg.Tier, seg.Coverage, formatDyadic(seg.Nodes))
	}
	p("")

	p("== batch re-verification ==")
	for _, it := range rep.Batch {
		flag := "ok"
		if it.Misaccepted {
			flag = "MISACCEPTED"
		}
		p("%-30s accepted=%-5v snapshot=%-11s audit=%-11s [%s]",
			it.Key, it.Accepted, it.SnapshotStatus, it.Status, flag)
		if it.Reason != "" {
			p("    %s", it.Reason)
		}
	}
	p("")

	p("== offline confirmation binding ==")
	if rep.BindingOK {
		p("bound to consumed versions: yes")
	} else {
		p("bound to consumed versions: NO")
		for _, e := range rep.BindingErrs {
			p("  binding error: %s", e)
		}
	}
	p("")

	if ref := rep.Reference; ref != nil && ref.LeafCount > 0 {
		p("== per-leaf reference check (small data) ==")
		p("leaves=%d overlaps=%d (ordinals %v) effective-revocations=%d future-revocations=%d",
			ref.LeafCount, ref.OverlapCount, ref.OverlapLeaves, ref.Effective, ref.NotYetEffective)
		if len(ref.GenerationSkip) > 0 {
			p("generation-skipped revocations at ordinals %v (predate winning issue)", ref.GenerationSkip)
		}
		if len(ref.Entangled) > 0 {
			p("purpose-entangled revocation ordinals %v (did not mask other purposes)", ref.Entangled)
		}
		if ref.Consistent() {
			p("range audit agrees with leaf-by-leaf reference: yes")
		} else {
			p("range audit agrees with leaf-by-leaf reference: NO")
			p("  cover mismatches   : %v", ref.CoverMismatch)
			p("  unproven mismatches: %v", ref.UnprovenWrong)
		}
		p("")
	}

	if len(rep.Misaccepted) > 0 {
		p("== misacceptance witnesses (verifiable leaf + ancestors) ==")
		for _, it := range rep.Misaccepted {
			p("%s status=%s witness-valid=%v", it.Key, it.SnapshotStatus, it.WitnessValid(rep.Root))
			p("  consumed: %s", it.Consumed.VersionID())
			if it.Entry != nil {
				p("  in-force: %s", it.Entry.VersionID())
			}
			if it.LeafProof != nil {
				p("  leaf   : %x", it.LeafProof.LeafHash)
				p("  ancestors: %s", strings.Join(it.LeafProof.Ancestors(), " "))
			}
			if it.Absence != nil {
				p("  absence of %s between %v and %v (both proofs verify=%v)",
					it.Absence.ID, versionOrNil(it.Absence.Predecessor), versionOrNil(it.Absence.Successor), it.Absence.Verify(rep.Root))
			}
			if it.Revocation != nil {
				p("  revocation: site=%s era=%d spans=%s", it.Revocation.Site, it.Revocation.Era, it.Revocation.SpanSet())
			}
		}
	}
	return nil
}

func versionOrNil(e *Entry) string {
	if e == nil {
		return "<none>"
	}
	return e.VersionID().String()
}

// RenderSparse writes the sparse incremental-revocation report.
func RenderSparse(w io.Writer, rep *SparseReport) error {
	p := func(format string, args ...interface{}) {
		fmt.Fprintf(w, format+"\n", args...)
	}
	p("sparse universe : [0,%d)", rep.Limit)
	p("root level      : L%d (root span %s)", rep.RootLevel, Span{0, uint64(1) << rep.RootLevel})
	p("materialized    : %d nodes", rep.Materialized)
	p("revoked union   : %s", rep.Revoked)
	p("incremental revocation updates:")
	for i, up := range rep.Updates {
		p("  #%d ordinals %-18s canonical %-26s nodes-accessed=%d",
			i+1, up.Ordinals, formatDyadic(up.Canonical), up.NodesAccessed)
	}
	return nil
}

// SortedEntries returns a copy sorted by version identity.
func SortedEntries(es []Entry) []Entry {
	out := append([]Entry(nil), es...)
	sort.Slice(out, func(i, j int) bool { return out[i].VersionID().Less(out[j].VersionID()) })
	return out
}

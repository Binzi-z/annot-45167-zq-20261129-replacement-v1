// Command audit runs the whole offline audit locally, entirely from
// synthesized data: the directory inventory, timestamps, era seals and
// signature-verification statuses are all generated, never read from disk.
//
// It reports, for the synthetic site set:
//   - the minimal consistent valid-credential coverage per purpose and the
//     unproven ranges;
//   - every mistakenly accepted credential, with a verifiable leaf and
//     ancestor witness;
//   - the cost (visited nodes and ranges) of one incremental revocation
//     against a high-depth sparse interval.
//
// The public fixture.json is also analyzed leaf-by-leaf as a reference check.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"example.invalid/localfixture/audit"
)

func main() {
	fixturePath := flag.String("fixture", "fixture.json", "path to the public fixture")
	outPath := flag.String("out", "", "optional path to write the JSON report")
	limit := flag.Int64("limit", 1<<16, "leaf index limit for the synthetic site")
	eras := flag.Int("eras", 8, "number of eras in the synthetic site")
	seed := flag.Int64("seed", 45167, "synthetic data seed")
	flag.Parse()

	report := map[string]any{}

	// 1. Public fixture, leaf-by-leaf reference.
	fx, err := audit.LoadFixture(*fixturePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		os.Exit(1)
	}
	report["fixture"] = audit.AnalyzeFixture(fx)

	// 2. Synthetic site: eras, seals, catalog, manifests, revocations,
	//    acceptances.
	cfg := audit.Config{
		Name:              "synthetic",
		Seed:              *seed,
		IndexLimit:        *limit,
		Eras:              *eras,
		Purposes:          []string{"login", "refresh"},
		LeavesPerEra:      64,
		RenewalsPerEra:    16,
		RevocationsPerEra: 8,
		AcceptancesPerEra: 12,
		QueuePlan: []audit.QueueGen{
			{Gen: 1, StartEra: 0, EndEra: *eras / 2},
			{Gen: 2, StartEra: *eras / 2},
		},
	}
	sc, err := audit.Generate(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate:", err)
		os.Exit(1)
	}
	ix, err := audit.BuildIndex(sc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "index:", err)
		os.Exit(1)
	}
	snap := ix.Snapshot()

	// 3. Era seals and catalog signatures, using the synthesized keys.
	keys := audit.SynthKeys("site-set/" + fmt.Sprint(*seed))
	counts := make([]int, len(sc.Eras))
	for _, m := range sc.Manifests {
		counts[m.Era]++
	}
	seals, err := audit.SealEras(sc.Eras, counts, audit.SynthPrivate("site-set/"+fmt.Sprint(*seed), "upload"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "seal:", err)
		os.Exit(1)
	}
	sealBreak := audit.VerifySeals(seals, counts, keys.Upload)
	catalogSigs := audit.SignCatalog(sc.Catalog, audit.SynthPrivate("site-set/"+fmt.Sprint(*seed), "offline"))
	catalogBad := audit.VerifyCatalog(sc.Catalog, keys.Offline, catalogSigs)

	report["site"] = map[string]any{
		"index_limit":     sc.IndexLimit,
		"eras":            len(sc.Eras),
		"manifests":       len(sc.Manifests),
		"catalog_entries": len(sc.Catalog),
		"catalog_bad":     catalogBad,
		"seal_break_at":   sealBreak,
		"coverage":        snap.Coverage,
		"unproven":        snap.Unproven,
		"findings":        snap.Findings,
		"stats":           snap.Stats,
	}

	// 4. Witness soundness: every finding must resolve and re-verify.
	witnessOK := true
	for _, f := range snap.Findings {
		if err := ix.VerifyWitness(f); err != nil {
			witnessOK = false
			fmt.Fprintln(os.Stderr, "bad witness:", err)
		}
	}
	report["witness_all_verifiable"] = witnessOK

	// 5. Incremental revocation cost on a high-depth sparse interval.
	const width = int64(1) << 30
	sparse := []audit.Span{{Lo: 0, Hi: width}}
	leaf := width/2 + 12345
	cost := audit.IncrementalRevoke(sparse, leaf)
	report["incremental_revoke"] = map[string]any{
		"segment":      cost.Segment,
		"leaf":         cost.Leaf,
		"visited":      cost.Visited,
		"depth":        cost.Depth,
		"before_parts": len(cost.SplitBefore),
		"after_parts":  len(cost.SplitAfter),
		"survivors":    audit.ApplyRevocation(sparse, leaf),
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "encode:", err)
		os.Exit(1)
	}
	if *outPath != "" {
		raw, _ := json.MarshalIndent(report, "", "  ")
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write:", err)
			os.Exit(1)
		}
	}
}

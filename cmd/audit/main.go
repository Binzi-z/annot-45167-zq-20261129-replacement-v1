// Command audit runs a fully local, synthesized credential audit. Directory,
// times and signature statuses are all synthesized; no network or wall clock is
// consulted.
package main

import (
	"flag"
	"fmt"
	"os"

	fixture "example.invalid/localfixture"
)

func main() {
	var (
		fixturePath = flag.String("fixture", "", "path to fixture.json for the public input")
		scenario    = flag.String("scenario", "small", "built-in scenario: small|fixture|sparse")
		depth       = flag.Uint("depth", 40, "sparse universe depth (sparse scenario)")
	)
	flag.Parse()

	var world *fixture.World
	var err error
	switch *scenario {
	case "small":
		world = fixture.SmallWorld()
	case "fixture":
		path := *fixturePath
		if path == "" {
			path = "fixture.json"
		}
		f, ferr := fixture.LoadFixture(path)
		if ferr != nil {
			fail(ferr)
		}
		world, err = fixture.FixtureWorld(*f)
	case "sparse":
		world = fixture.SparseWorld(uint(*depth))
	default:
		fail(fmt.Errorf("unknown scenario %q", *scenario))
	}
	if err != nil {
		fail(err)
	}

	rep, err := fixture.Audit(world)
	if err != nil {
		fail(err)
	}
	if err := fixture.Render(os.Stdout, rep); err != nil {
		fail(err)
	}

	if *scenario == "sparse" {
		srep, err := fixture.AuditSparse(world)
		if err != nil {
			fail(err)
		}
		fmt.Println()
		if err := fixture.RenderSparse(os.Stdout, srep); err != nil {
			fail(err)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "audit:", err)
	os.Exit(1)
}

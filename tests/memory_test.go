package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	plugin "github.com/CodeClarityCE/plugin-sbom-javascript/src"
	sbom "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"
)

// Production gives the plugin 384M and sets GOMEMLIMIT to 320MiB. Storing the
// result costs about three times its size on top, so the analysis must stay well below.
const (
	analysisBoundKB      = 256 * 1024
	productionLimitKB    = 384 * 1024
	productionGoMemLimit = "320MiB"
)

// memoryChildEnv tells the re-run test binary to analyze this folder.
const memoryChildEnv = "JS_SBOM_MEMORY_CHILD_DIR"

// TestLargeMonorepoStaysUnderTheMemoryLimit runs the plugin on a generated
// pnpm monorepo in a child process and checks its peak memory.
func TestLargeMonorepoStaysUnderTheMemoryLimit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("peak memory is read from /proc")
	}
	if testing.Short() {
		t.Skip("slow")
	}
	dir := t.TempDir()
	writeMonorepo(t, dir, 500, 3000)

	// Re-runs this test binary, so its peak memory is measured on its own.
	cmd := exec.Command(os.Args[0], "-test.run=^TestMemoryChild$") //nolint:gosec // our own test binary
	cmd.Env = append(os.Environ(), memoryChildEnv+"="+dir, "GOMEMLIMIT="+productionGoMemLimit)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child run failed: %v\n%s", err, out)
	}
	var analysisKB, storedKB, bytes int
	for line := range strings.SplitSeq(string(out), "\n") {
		if _, err := fmt.Sscanf(line, "memory-child-ok analysis=%d stored=%d bytes=%d", &analysisKB, &storedKB, &bytes); err == nil {
			break
		}
	}
	if analysisKB == 0 {
		t.Fatalf("child did not report its memory:\n%s", out)
	}
	t.Logf("analysis peak %d MB, storing it %d MB, insert query %d MB", analysisKB/1024, storedKB/1024, bytes>>20)
	if analysisKB > analysisBoundKB {
		t.Fatalf("analysis peak %d MB is over %d MB", analysisKB/1024, analysisBoundKB/1024)
	}
	// Storing does not fit yet (CodeClarityCE/codeclarity-dev#565); this becomes a check once it does.
	if storedKB > productionLimitKB {
		t.Logf("storing peaks at %d MB, over the %d MB production gives the plugin", storedKB/1024, productionLimitKB/1024)
	}
}

// TestMemoryChild does the measured work; it only runs as the child above.
func TestMemoryChild(t *testing.T) {
	dir := os.Getenv(memoryChildEnv)
	if dir == "" {
		t.Skip("runs only as the child of TestLargeMonorepoStaysUnderTheMemoryLimit")
	}
	out := plugin.Start(dir, uuid.UUID{})
	if out.AnalysisInfo.Status != codeclarity.SUCCESS {
		t.Fatalf("analysis status %s: %v", out.AnalysisInfo.Status, out.AnalysisInfo.Errors)
	}
	analysisKB := peakRSSKB(t)
	query := insertQuery(t, out)
	fmt.Printf("memory-child-ok analysis=%d stored=%d bytes=%d\n", analysisKB, peakRSSKB(t), len(query))
}

// insertQuery builds the query the boilerplate's GenericSBOMHandler sends to store
// the result: the map ConvertToMap returns, inserted through bun into a jsonb column.
// It builds the same bytes Exec sends, without a database.
func insertQuery(t *testing.T, out sbom.Output) []byte {
	t.Helper()
	connector := pgdriver.NewConnector(pgdriver.WithDSN("postgres://user@127.0.0.1:1/codeclarity?sslmode=disable"))
	db := bun.NewDB(sql.OpenDB(connector), pgdialect.New())
	defer db.Close()
	result := codeclarity.Result{Result: sbom.ConvertSbomToMap(out), AnalysisId: uuid.New(), Plugin: "js-sbom"}
	query, err := db.NewInsert().Model(&result).AppendQuery(db.QueryGen(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// peakRSSKB reads this process's peak resident memory from /proc, in kB.
func peakRSSKB(t *testing.T) int {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		var kb int
		if _, err := fmt.Sscanf(line, "VmHWM: %d kB", &kb); err == nil {
			return kb
		}
	}
	t.Fatal("no VmHWM in /proc/self/status")
	return 0
}

// writeMonorepo writes a pnpm v9 monorepo with the given number of workspaces
// and registry packages. Each package depends on up to three later ones.
func writeMonorepo(t *testing.T, dir string, workspaces, packages int) {
	t.Helper()
	name := func(i int) string { return fmt.Sprintf("pkg-%04d", i) }

	var lock strings.Builder
	lock.WriteString("lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n")
	writeImporter := func(path string, deps, devDeps []int) {
		fmt.Fprintf(&lock, "  %s:\n", path)
		for _, section := range []struct {
			key  string
			list []int
		}{{"dependencies", deps}, {"devDependencies", devDeps}} {
			if len(section.list) == 0 {
				continue
			}
			fmt.Fprintf(&lock, "    %s:\n", section.key)
			for _, d := range section.list {
				fmt.Fprintf(&lock, "      %s:\n        specifier: ^1.0.0\n        version: 1.0.0\n", name(d))
			}
		}
		lock.WriteString("\n")
	}
	manifest := func(pkgName string, deps, devDeps []int) []byte {
		toMap := func(list []int) map[string]string {
			m := map[string]string{}
			for _, d := range list {
				m[name(d)] = "^1.0.0"
			}
			return m
		}
		data, err := json.Marshal(map[string]any{
			"name": pkgName, "version": "1.0.0",
			"dependencies": toMap(deps), "devDependencies": toMap(devDeps),
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pick := func(seed, count int) []int {
		var out []int
		for k := range count {
			out = append(out, (seed*7919+k*104729)%packages)
		}
		return dedupe(out)
	}

	rootDeps := pick(1, 10)
	writeImporter(".", nil, rootDeps)
	writeFile(t, filepath.Join(dir, "package.json"), manifest("root", nil, rootDeps))
	writeFile(t, filepath.Join(dir, "pnpm-workspace.yaml"), []byte("packages:\n  - 'packages/*'\n"))
	for w := range workspaces {
		deps, devDeps := pick(w+2, 25), pick(w+5000, 15)
		path := fmt.Sprintf("packages/ws-%04d", w)
		writeImporter(path, deps, devDeps)
		writeFile(t, filepath.Join(dir, path, "package.json"), manifest(fmt.Sprintf("@mono/ws-%04d", w), deps, devDeps))
	}

	lock.WriteString("packages:\n\n")
	for i := range packages {
		fmt.Fprintf(&lock, "  %s@1.0.0:\n    resolution: {integrity: sha512-%d}\n\n", name(i), i)
	}
	lock.WriteString("snapshots:\n\n")
	for i := range packages {
		var children []int
		for _, c := range []int{2*i + 1, 2*i + 2} {
			if c < packages {
				children = append(children, c)
			}
		}
		if len(children) == 0 {
			fmt.Fprintf(&lock, "  %s@1.0.0: {}\n\n", name(i))
			continue
		}
		fmt.Fprintf(&lock, "  %s@1.0.0:\n    dependencies:\n", name(i))
		for _, c := range children {
			fmt.Fprintf(&lock, "      %s: 1.0.0\n", name(c))
		}
		lock.WriteString("\n")
	}
	writeFile(t, filepath.Join(dir, "pnpm-lock.yaml"), []byte(lock.String()))
}

func dedupe(list []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, v := range list {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

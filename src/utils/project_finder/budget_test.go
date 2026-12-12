package project_finder

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	packageManager "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

func repeated(count int, format string) []string {
	patterns := make([]string, count)
	for i := range patterns {
		patterns[i] = fmt.Sprintf(format, i)
	}
	return patterns
}

// Once the budget is used up, the search ends with little more work.
func TestTheSearchStopsWhenTheBudgetRunsOut(t *testing.T) {
	folder := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(folder, strings.Repeat("a/", 50)), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(folder, "yarn.lock"), []byte("__metadata:\n"), 0o600))
	root, err := os.OpenRoot(folder)
	require.NoError(t, err)
	defer root.Close()

	tests := map[packageManager.PACKAGE_MANAGER][][]string{
		packageManager.YARN: {slices.Concat(repeated(4_999, "!a%d"), repeated(4_999, "b%d"))},
		packageManager.NPM: {
			slices.Concat(repeated(4_999, "!a%d"), repeated(4_999, "b%d")),
			slices.Concat(repeated(4_999, "b%d"), repeated(4_999, "!a%d")),
			repeated(9_999, "**/a/**/x%d/**"),
		},
		packageManager.PNPM: {append(repeated(9_998, "!**/a/**/x%d"), "**")},
	}
	for manager, lists := range tests {
		for _, patterns := range lists {
			finder := newWorkspaceFinder(root, types.ProjectInformation{PackageManager: manager}, 100_000)
			before := cpuTime(t)
			_, skipped := finder.findAll(types.WorkspacePatterns(patterns...))
			used := cpuTime(t) - before
			assert.Zero(t, finder.limit)
			assert.Contains(t, skipped, types.SkippedFolder{Path: ".", Reason: tooManyFolders})
			assert.Less(t, used, time.Second, "%s %s", manager, patterns[0])
		}
	}
}

// Every position kept in a pattern is paid for, so their number is bounded by the budget.
func TestKeptStatesCostBudget(t *testing.T) {
	patterns := make([]pattern, 1000)
	for i := range patterns {
		patterns[i] = pattern{anyDepth}
	}
	limit := budget(1_000_000)
	states := start(patterns, &limit)
	for range 10 {
		states = advance(states, "a", false, &limit)
	}
	used := 1_000_000 - int(limit)
	// Each pattern keeps two positions; each step reads one and keeps two.
	assert.GreaterOrEqual(t, used, 11*len(states)*stateCost)

	limit = budget(len(patterns) * stateCost)
	assert.Nil(t, start(patterns, &limit))
	assert.Zero(t, limit)
}

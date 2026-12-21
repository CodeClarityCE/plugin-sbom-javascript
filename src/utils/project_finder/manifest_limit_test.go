package project_finder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	packageManager "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Once the workspace package.json files read reach the total limit, the rest are skipped.
func TestWorkspacesPastTheTotalManifestLimitAreSkipped(t *testing.T) {
	folder := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		path := filepath.Join(folder, "packages", name, "package.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(`{"name": "`+name+`", "description": "`+strings.Repeat("x", 1000)+`"}`), 0o600))
	}
	root, err := os.OpenRoot(folder)
	require.NoError(t, err)
	defer root.Close()

	finder := newWorkspaceFinder(root, types.ProjectInformation{PackageManager: packageManager.NPM}, searchBudget)
	finder.manifestLimit = 1536 // room for "a" only
	found, skipped := finder.findAll(types.WorkspacePatterns("packages/*"))

	assert.Contains(t, found, "packages/a")
	assert.Len(t, found, 1)
	reason := "the workspace package.json files are over the 1 KB limit in total, so this one was not analyzed"
	assert.Equal(t, []types.SkippedFolder{{Path: "packages/b", Reason: reason}, {Path: "packages/c", Reason: reason}}, skipped)
}

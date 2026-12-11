package main

import (
	"os"
	"path/filepath"
	"testing"

	plugin "github.com/CodeClarityCE/plugin-sbom-javascript/src"
	sbom "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js"
	boilerplates "github.com/CodeClarityCE/utility-boilerplates"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const yarnLock = "# yarn lockfile v1\n"

// analyze runs the plugin on a project made of the given files and returns what is stored.
func analyze(t *testing.T, files map[string]string) (map[string]any, []string) {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	}
	analyzer := &plugin.JSSBOMAnalyzer{}
	output, err := analyzer.AnalyzeProject(root, uuid.NewString(), nil)
	require.NoError(t, err)
	require.Equal(t, codeclarity.SUCCESS, output.GetStatus())
	result := analyzer.ConvertToMap(output)
	names := []string{}
	for name := range result["workspaces"].(map[string]sbom.WorkSpace) {
		names = append(names, name)
	}
	return result, names
}

func TestNamedWorkspacesThatCannotBeReadAreReported(t *testing.T) {
	result, names := analyze(t, map[string]string{
		"package.json":            `{"name": "root", "workspaces": ["packages/a", "packages/b", "./packages/c/", "packages/gone", "apps/x/y"]}`,
		"yarn.lock":               yarnLock,
		"packages/a/package.json": `{"name": "a"}`,
		"packages/b":              "../shared/b",
		"packages/c/package.json": "../../shared/package.json",
		"apps/x":                  "../shared/x",
	})

	assert.Equal(t, []boilerplates.SkippedFolder{
		{Path: "packages/b", Reason: "the workspace is not a folder"},
		{Path: "packages/c", Reason: "package.json could not be read"},
		{Path: "apps/x/y", Reason: "the workspace is not a folder"},
	}, result["skipped_folders"])
	assert.ElementsMatch(t, []string{".", "packages/a"}, names)
}

func TestAWorkspacePatternBelowAFileIsReported(t *testing.T) {
	result, names := analyze(t, map[string]string{
		"package.json":        `{"name": "root", "workspaces": ["packages/*", "apps/*", "none/*"]}`,
		"yarn.lock":           yarnLock,
		"packages":            "../shared/packages",
		"apps/a/package.json": `{"name": "a"}`,
		"apps/README.md":      "apps",
	})

	assert.Equal(t, []boilerplates.SkippedFolder{{Path: "packages", Reason: "the workspace is not a folder"}}, result["skipped_folders"])
	assert.ElementsMatch(t, []string{".", "apps/a"}, names)
}

func TestExcludedPnpmWorkspacesAreNotReported(t *testing.T) {
	result, _ := analyze(t, map[string]string{
		"package.json":        `{"name": "root"}`,
		"pnpm-lock.yaml":      "lockfileVersion: '9.0'\nimporters:\n  .: {}\n",
		"pnpm-workspace.yaml": "packages:\n  - packages/b\n  - '!packages/b'\n",
		"packages/b":          "../shared/b",
	})
	assert.NotContains(t, result, "skipped_folders")
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	plugin "github.com/CodeClarityCE/plugin-sbom-javascript/src"
	boilerplates "github.com/CodeClarityCE/utility-boilerplates"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// padded returns a JSON object of about size bytes.
func padded(size int) string {
	return `{"name": "big", "description": "` + strings.Repeat("x", size) + `"}`
}

// failureDescriptions runs the plugin, expects a failure, and returns its error descriptions.
func failureDescriptions(t *testing.T, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	}
	out := plugin.Start(root, uuid.UUID{})
	require.Equal(t, codeclarity.FAILURE, out.AnalysisInfo.Status)
	var descriptions []string
	for _, e := range out.AnalysisInfo.Errors {
		descriptions = append(descriptions, e.Public.Description)
	}
	return descriptions
}

func TestFilesOverTheirLimitFailTheAnalysis(t *testing.T) {
	tests := map[string]struct {
		files map[string]string
		want  string
	}{
		"lockfile": {
			files: map[string]string{
				"package.json":   `{"name": "root"}`,
				"pnpm-lock.yaml": "lockfileVersion: '9.0'\n#" + strings.Repeat("x", 20<<20),
			},
			want: "pnpm-lock.yaml is over the 20 MB limit, so the project was not analyzed",
		},
		"root package.json": {
			files: map[string]string{"package.json": padded(16 << 20), "yarn.lock": yarnLock},
			want:  "package.json is over the 16 MB limit, so the project was not analyzed",
		},
		"pnpm-workspace.yaml": {
			files: map[string]string{
				"package.json":        `{"name": "root"}`,
				"pnpm-lock.yaml":      "lockfileVersion: '9.0'\n",
				"pnpm-workspace.yaml": "packages: []\n#" + strings.Repeat("x", 1<<20),
			},
			want: "pnpm-workspace.yaml is over the 1 MB limit, so the project was not analyzed",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Contains(t, failureDescriptions(t, test.files), test.want)
		})
	}
}

func TestAWorkspacePackageFileOverTheLimitIsSkipped(t *testing.T) {
	result, names := analyze(t, map[string]string{
		"package.json":              `{"name": "root", "workspaces": ["packages/*"]}`,
		"yarn.lock":                 yarnLock,
		"packages/big/package.json": padded(16 << 20),
		"packages/ok/package.json":  `{"name": "ok"}`,
	})

	assert.Equal(t, []boilerplates.SkippedFolder{
		{Path: "packages/big", Reason: "its package.json is over the 16 MB limit"},
	}, result["skipped_folders"])
	assert.ElementsMatch(t, []string{".", "packages/ok"}, names)
}

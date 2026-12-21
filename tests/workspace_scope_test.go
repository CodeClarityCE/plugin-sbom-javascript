package main

import (
	"testing"

	plugin "github.com/CodeClarityCE/plugin-sbom-javascript/src"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/properties"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The root lists every lockfile package; each other workspace lists only the
// packages its own dependencies reach.
func TestWorkspacesListOnlyThePackagesTheyReach(t *testing.T) {
	out := plugin.Start(restoreFixture(t, "yarn_workspace"), uuid.UUID{})
	require.Equal(t, codeclarity.SUCCESS, out.AnalysisInfo.Status)
	require.Greater(t, len(out.WorkSpaces), 1)

	count := func(name string) int {
		n := 0
		for _, versions := range out.WorkSpaces[name].Dependencies {
			n += len(versions)
		}
		return n
	}
	root := count(properties.DEFAULT_WORKSPACE_CHARACTER)
	for name, workspace := range out.WorkSpaces {
		if name == properties.DEFAULT_WORKSPACE_CHARACTER {
			continue
		}
		assert.Less(t, count(name), root, name)
		for dep, versions := range workspace.Dependencies {
			for version, info := range versions {
				assert.True(t, info.Direct || info.Transitive, "%s lists %s@%s, which it does not reach", name, dep, version)
			}
		}
	}
}

package main

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/utils/project_finder"
	boilerplates "github.com/CodeClarityCE/utility-boilerplates"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	npmLock   = `{"name": "root", "lockfileVersion": 3, "packages": {}}`
	pnpmLock  = "lockfileVersion: '9.0'\nimporters:\n  .: {}\n"
	berryLock = "__metadata:\n  version: 8\n"

	manifestUnreadable = "package.json could not be read"
	outsideProject     = "the workspace is outside the project"
	patternUnsupported = "the workspace pattern is not supported"
)

// project writes files into a new folder. A body starting with "-> " makes a symbolic link.
func project(t *testing.T, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "project")
	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		if target, ok := strings.CutPrefix(files[name], "-> "); ok {
			require.NoError(t, os.Symlink(target, path))
			continue
		}
		require.NoError(t, os.WriteFile(path, []byte(files[name]), 0o600))
	}
	return root
}

// find returns the workspaces and skipped folders of a project.
func find(t *testing.T, root string) ([]string, []types.SkippedFolder) {
	t.Helper()
	information, err := project_finder.ReadPackageFiles(root)
	require.NoError(t, err)
	return slices.Sorted(maps.Keys(information.WorkSpacesPackageFileData)), information.SkippedFolders
}

// withPackages adds a package.json to each folder.
func withPackages(files map[string]string, folders ...string) map[string]string {
	for _, folder := range folders {
		files[folder+"/package.json"] = fmt.Sprintf(`{"name": %q, "version": "1.0.0"}`, folder)
	}
	return files
}

func workspaces(patterns ...string) string {
	return fmt.Sprintf(`{"name": "root", "private": true, "workspaces": ["%s"]}`, strings.Join(patterns, `", "`))
}

func TestWorkspacePatterns(t *testing.T) {
	folders := []string{
		"packages/a", "packages/a/nested", "packages/b", "packages/b/test/fixture", "packages/.hidden",
		"packages/a/node_modules/dep", "packages/node_modules/dep", "apps", "apps/web", "apps/web-e2e", "other/packages/x", "docs", ".config/tool",
	}
	npm, yarn1, berry, pnpm := "npm", "yarn1", "berry", "pnpm"
	tests := []struct {
		name     string
		managers []string
		patterns []string
		want     []string
	}{
		{"one level", nil, []string{"packages/*"}, []string{"packages/a", "packages/b"}},
		{"any depth", nil, []string{"packages/**"}, []string{"packages/a", "packages/a/nested", "packages/b", "packages/b/test/fixture"}},
		{"any depth in the middle", nil, []string{"packages/**/fixture"}, []string{"packages/b/test/fixture"}},
		{"leading ./ and trailing /", nil, []string{"./packages/*/", "./docs/"}, []string{"docs", "packages/a", "packages/b"}},
		{"part of a name", nil, []string{"apps/web-*", "doc?"}, []string{"apps/web-e2e", "docs"}},
		{"class and braces", nil, []string{"packages/[a]", "{docs,apps/{web,none}}"}, []string{"apps/web", "docs", "packages/a"}},
		{"hidden folders are matched by name only", nil, []string{"*/tool", ".config/*"}, []string{".config/tool"}},
		{"node_modules is never searched", nil, []string{"packages/*/*/dep", "packages/a/node_modules/dep"}, []string{}},
		{"star alone", nil, []string{"*"}, []string{"apps", "docs"}},
		{"exclude one folder", []string{npm, pnpm}, []string{"packages/**", "!packages/b"}, []string{"packages/a", "packages/a/nested", "packages/b/test/fixture"}},
		{"yarn berry excludes the folders below a name", []string{berry}, []string{"packages/**", "!packages/b"}, []string{"packages/a", "packages/a/nested"}},
		{"yarn berry excludes one folder for a wildcard", []string{berry}, []string{"packages/**", "!packages/?"}, []string{"packages/a/nested", "packages/b/test/fixture"}},
		{"exclude a folder and those below", []string{npm, berry, pnpm}, []string{"packages/**", "!packages/b/**"}, []string{"packages/a", "packages/a/nested"}},
		{"yarn berry: a wildcard never matches where it starts", []string{berry}, []string{"apps/**", "*/web"}, []string{"apps/web", "apps/web-e2e"}},
		{"any depth includes the folder", []string{npm, yarn1, pnpm}, []string{"apps/**"}, []string{"apps", "apps/web", "apps/web-e2e"}},
		{"yarn classic has no exclusions", []string{yarn1}, []string{"packages/*", "!packages/b"}, []string{"packages/a", "packages/b"}},
		{"exclude any depth", []string{npm, berry, pnpm}, []string{"packages/**", "!**/test/**"}, []string{"packages/a", "packages/a/nested", "packages/b"}},
		{"exclusions match hidden folders", []string{npm, berry}, []string{".config/*", "!*/tool"}, []string{}},
		{"pnpm exclusions do not match hidden folders", []string{pnpm}, []string{".config/*", "!*/tool"}, []string{".config/tool"}},
		{"exclusion first", []string{berry, pnpm}, []string{"!packages/b", "packages/*"}, []string{"packages/a"}},
		{"npm lets a later pattern win", []string{npm}, []string{"packages/*", "!packages/b", "packages/b"}, []string{"packages/a", "packages/b"}},
		{"npm drops a leading /", []string{npm}, []string{"/packages/*"}, []string{"packages/a", "packages/b"}},
	}
	for _, test := range tests {
		managers := test.managers
		if managers == nil {
			managers = []string{npm, yarn1, berry, pnpm}
		}
		for _, manager := range managers {
			t.Run(test.name+"/"+manager, func(t *testing.T) {
				files := withPackages(map[string]string{"package.json": workspaces(test.patterns...)}, folders...)
				switch manager {
				case npm:
					files["package-lock.json"] = npmLock
				case yarn1:
					files["yarn.lock"] = yarnLock
				case berry:
					files["yarn.lock"] = berryLock
				case pnpm:
					files["package.json"] = `{"name": "root"}`
					files["pnpm-lock.yaml"] = pnpmLock
					files["pnpm-workspace.yaml"] = "packages:\n  - '" + strings.Join(test.patterns, "'\n  - '") + "'\n"
				}
				names, skipped := find(t, project(t, files))
				assert.ElementsMatch(t, test.want, names)
				assert.Empty(t, skipped)
			})
		}
	}
}

func TestWorkspacesInTheObjectForm(t *testing.T) {
	names, _ := find(t, project(t, withPackages(map[string]string{
		"package.json": `{"workspaces": {"packages": ["packages/*"], "nohoist": ["**/x"]}}`,
		"yarn.lock":    yarnLock,
	}, "packages/a", "packages/a/deep")))
	assert.Equal(t, []string{"packages/a"}, names)
}

func TestYarnBerryWorkspacesCanListWorkspaces(t *testing.T) {
	files := withPackages(map[string]string{
		"package.json":            workspaces("packages/*"),
		"packages/a/package.json": `{"name": "a", "workspaces": ["plugins/*", "../../shared", "!plugins/off"]}`,
		"packages/loop":           "-> .",
	}, "packages/a/plugins/p", "packages/a/plugins/off", "shared")

	files["yarn.lock"] = berryLock
	names, _ := find(t, project(t, files))
	assert.Equal(t, []string{"packages/a", "packages/a/plugins/p", "shared"}, names)

	files["yarn.lock"] = yarnLock
	names, _ = find(t, project(t, files))
	assert.Equal(t, []string{"packages/a"}, names)
}

func TestNestedFilesDoNotFailTheAnalysis(t *testing.T) {
	result, names := analyze(t, withPackages(map[string]string{
		"package.json":                         workspaces("packages/*"),
		"yarn.lock":                            yarnLock,
		"packages/a/test/fixture/package.json": "not json",
		"packages/a/test/locked/yarn.lock":     yarnLock,
		"packages/lockonly/yarn.lock":          yarnLock,
		"packages/empty/README.md":             "nothing here",
		"packages/bad/package.json":            "not json",
		"packages/bom/package.json":            "\xef\xbb\xbf" + `{"name": "bom"}`,
		"packages/bundle/package.json":         `{"name": "bundle", "bundleDependencies": true, "bundledDependencies": false}`,
	}, "packages/a"))

	assert.ElementsMatch(t, []string{".", "packages/a", "packages/bom", "packages/bundle"}, names)
	assert.Equal(t, []boilerplates.SkippedFolder{{Path: "packages/bad", Reason: manifestUnreadable}}, result["skipped_folders"])
}

func TestRootManifest(t *testing.T) {
	for name, body := range map[string]string{
		"byte order mark":          "\xef\xbb\xbf" + `{"name": "root"}`,
		"bundleDependencies true":  `{"name": "root", "bundleDependencies": true}`,
		"bundleDependencies list":  `{"name": "root", "bundleDependencies": ["a"]}`,
		"bundledDependencies true": `{"name": "root", "bundledDependencies": true}`,
	} {
		t.Run(name, func(t *testing.T) {
			lock := `{"name": "root", "lockfileVersion": 3, "packages": {"": {"name": "root", "bundleDependencies": true}}}`
			_, names := analyze(t, map[string]string{"package.json": body, "package-lock.json": lock})
			assert.Equal(t, []string{"."}, names)
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		root := project(t, map[string]string{"package.json": "not json", "yarn.lock": yarnLock})
		_, err := project_finder.ReadPackageFiles(root)
		assert.Error(t, err)
	})
	t.Run("link out of the project", func(t *testing.T) {
		root := project(t, map[string]string{"../outside/package.json": `{"name": "outside"}`, "package.json": "-> ../outside/package.json", "yarn.lock": yarnLock})
		_, err := project_finder.ReadPackageFiles(root)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), root)
	})
}

func TestWorkspacesOutsideTheProjectAreNotRead(t *testing.T) {
	outside := withPackages(map[string]string{}, "../outside", "../outside/a")
	for _, pattern := range []string{"../*", "../outside", "packages/../../outside/*", "/outside/*", "packages/*", "packages/link/*", "packages/**"} {
		t.Run(pattern, func(t *testing.T) {
			files := maps.Clone(outside)
			files["package.json"] = workspaces(pattern)
			files["yarn.lock"] = berryLock
			files["packages/link"] = "-> ../../outside"
			root := project(t, files)
			names, skipped := find(t, root)
			assert.Empty(t, names)
			require.Len(t, skipped, 1)
			assert.NotContains(t, skipped[0].Path, root)
			if !strings.HasPrefix(pattern, "packages/*") && !strings.HasPrefix(pattern, "packages/link") {
				assert.Equal(t, types.SkippedFolder{Path: filepath.Clean(pattern), Reason: outsideProject}, skipped[0])
			}
		})
	}
}

func TestLinkedWorkspacesInsideTheProject(t *testing.T) {
	names, skipped := find(t, project(t, withPackages(map[string]string{
		"package.json":    workspaces("packages/*", "packages/**"),
		"yarn.lock":       yarnLock,
		"packages/linked": "-> ../shared",
		"packages/broken": "-> ../gone",
		"packages/file":   "-> ../yarn.lock",
		"packages/up":     "-> ..",
	}, "packages/a", "shared", "shared/below")))
	// A link is matched itself, but the folders below it are not searched.
	assert.Equal(t, []string{"packages/a", "packages/linked", "packages/up"}, names)
	assert.Empty(t, skipped)
}

func TestUnsupportedPatternsAreReported(t *testing.T) {
	names, skipped := find(t, project(t, withPackages(map[string]string{
		"package.json": workspaces("packages/+(a|b)", "packages/!(b)", "packages/[a", "packages/{a", "packages/*"),
		"yarn.lock":    yarnLock,
	}, "packages/a")))
	assert.Equal(t, []string{"packages/a"}, names)
	assert.Equal(t, []types.SkippedFolder{
		{Path: "packages/+(a|b)", Reason: patternUnsupported},
		{Path: "packages/!(b)", Reason: patternUnsupported},
		{Path: "packages/[a", Reason: patternUnsupported},
		{Path: "packages/{a", Reason: patternUnsupported},
	}, skipped)
}

func TestUnreadableFolderIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every folder")
	}
	root := project(t, withPackages(map[string]string{
		"package.json": workspaces("packages/**"),
		"yarn.lock":    yarnLock,
	}, "packages/a", "packages/b/locked", "packages/c"))
	locked := filepath.Join(root, "packages/b")
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) //nolint:gosec // a folder needs x to be removed
	names, skipped := find(t, root)
	assert.Equal(t, []string{"packages/a", "packages/c"}, names)
	require.Len(t, skipped, 1)
	assert.Equal(t, "packages/b", skipped[0].Path)
}

func TestSkippedWorkspacesAreInAFixedOrder(t *testing.T) {
	files := map[string]string{"package.json": workspaces("packages/*"), "yarn.lock": yarnLock}
	want := []types.SkippedFolder{}
	for i := range 20 {
		folder := fmt.Sprintf("packages/p%02d", i)
		files[folder+"/package.json"] = "not json"
		want = append(want, types.SkippedFolder{Path: folder, Reason: manifestUnreadable})
	}
	root := project(t, files)
	for range 5 {
		_, skipped := find(t, root)
		assert.Equal(t, want, skipped)
	}
}

func TestHostilePatternsEndQuickly(t *testing.T) {
	deep := strings.Repeat("a/", 60) + "a"
	links := map[string]string{"yarn.lock": berryLock}
	for i := range 10 {
		links[fmt.Sprintf("l%d", i)] = "-> ."
	}
	many := make([]string, 20000)
	for i := range many {
		many[i] = fmt.Sprintf("**/a/**/a/**/x%d/**", i)
	}
	tests := map[string][]string{
		"repeated **":       {strings.Repeat("**/a/", 200) + "b"},
		"repeated *":        {strings.Repeat("*a", 200) + "b/" + strings.Repeat("*/", 200)},
		"braces":            {strings.Repeat("{a,a}", 200), strings.Repeat("{a,", 300) + strings.Repeat("}", 300)},
		"links to itself":   {"*", strings.Repeat("*/", 50), "l0/l1/l2/**"},
		"thousands":         many,
		"excluded":          append([]string{"**"}, "!"+strings.Repeat("**/a/", 200)+"b"),
		"thousands of both": append(slices.Clone(many), "!"+strings.Join(many[:10], "\", \"!")),
	}
	for name, patterns := range tests {
		for manager, lock := range map[string]string{"yarn.lock": berryLock, "package-lock.json": npmLock} {
			t.Run(name+"/"+manager, func(t *testing.T) {
				files := withPackages(maps.Clone(links), deep)
				delete(files, "yarn.lock")
				files[manager] = lock
				files["package.json"] = workspaces(patterns...)
				root := project(t, files)
				start := time.Now()
				_, err := project_finder.ReadPackageFiles(root)
				assert.NoError(t, err)
				assert.Less(t, time.Since(start), 20*time.Second)
			})
		}
	}
}

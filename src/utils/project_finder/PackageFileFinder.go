package project_finder

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	packageManager "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/utils/file"
)

func ReadPackageFiles(directory string) (projectInformation types.ProjectInformation, err error) {
	directory = filepath.Clean(directory)

	// Verify that there is a package.json and lock file pair
	project, err := findProject(directory)
	if err != nil {
		return project, err
	}
	if project.PackageFile == "" && project.LockFile == "" {
		return project, fmt.Errorf("no package.json and lock file pair found")
	}
	if project.LockFile == "" {
		return project, fmt.Errorf("no lock file found")
	}

	// Workspace paths come from the project's own files, so reads stay inside the project.
	projectRoot, err := os.OpenRoot(directory)
	if err != nil {
		return project, err
	}
	defer projectRoot.Close()

	packageFile, _, err := readPackageFile(projectRoot, "package.json", nil)
	if err != nil {
		return project, err
	}

	// pnpm reads its workspaces from pnpm-workspace.yaml only, when the file exists.
	if project.PackageManager == packageManager.PNPM {
		patterns, found, err := readPnpmWorkspacePatterns(projectRoot)
		if err != nil {
			return project, err
		}
		if found {
			packageFile.WorkSpaces = patterns
		}
	}

	project.PackageFileData = packageFile
	project.WorkSpacesPackageFileData, project.SkippedFolders = findWorkspaces(projectRoot, project, packageFile.WorkSpaces)

	return project, nil
}

// readPnpmWorkspacePatterns reads the package patterns in pnpm-workspace.yaml, and whether the file exists.
// Entries that are not strings are kept, to be reported.
func readPnpmWorkspacePatterns(root *os.Root) (types.WorkspacesField, bool, error) {
	opened, err := root.Open("pnpm-workspace.yaml")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer opened.Close()
	data, err := file.ReadLimited(opened, "pnpm-workspace.yaml", file.PnpmWorkspaceLimit)
	if err != nil {
		return nil, true, err
	}
	// A node keeps aliases as they are written, so they are never expanded.
	var manifest struct {
		Packages yaml.Node `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		return nil, true, fmt.Errorf("parsing pnpm-workspace.yaml: %w", err)
	}
	// An alias is followed one step, to the value it names, which is never expanded further.
	packages := followAlias(&manifest.Packages)
	entries := []*yaml.Node{packages}
	switch packages.Kind {
	case 0:
		return nil, true, nil
	case yaml.SequenceNode:
		entries = packages.Content
	}
	var patterns types.WorkspacesField
	for _, entry := range entries {
		entry = followAlias(entry)
		switch {
		case entry.Kind == yaml.ScalarNode && entry.Tag == "!!str":
			patterns = append(patterns, types.WorkspacePattern{Text: entry.Value})
		case entry.Kind == yaml.ScalarNode:
			patterns = append(patterns, types.NotTextPattern(entry.Value))
		case entry.Kind == yaml.AliasNode:
			patterns = append(patterns, types.NotTextPattern("*"+entry.Value))
		case entry.Kind == yaml.SequenceNode:
			patterns = append(patterns, types.NotTextPattern("[...]"))
		default:
			patterns = append(patterns, types.NotTextPattern("{...}"))
		}
	}
	return patterns, true, nil
}

func followAlias(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		return node.Alias
	}
	return node
}

// findProject finds the package.json and lock file in directory.
func findProject(directory string) (project types.ProjectInformation, err error) {
	managers := map[string]packageManager.PACKAGE_MANAGER{
		"package-lock.json": packageManager.NPM,
		"pnpm-lock.yaml":    packageManager.PNPM,
		"yarn.lock":         packageManager.YARN,
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return project, err
	}
	// Entries are sorted by name, so with several lock files the last one is used.
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		file := filepath.Join(directory, entry.Name())
		relative := filepath.Join(filepath.Base(directory), entry.Name())
		if entry.Name() == "package.json" {
			project.PackageFile = file
			project.RelativePackagePath = relative
		} else if manager, ok := managers[entry.Name()]; ok {
			project.LockFile = file
			project.RelativeLockFilePath = relative
			project.PackageManager = manager
		}
	}
	return project, nil
}

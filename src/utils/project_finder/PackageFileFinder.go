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

	packageFile, err := readPackageFile(projectRoot, "package.json", nil)
	if err != nil {
		return project, err
	}

	// pnpm lists workspaces in pnpm-workspace.yaml, not package.json.
	if project.PackageManager == packageManager.PNPM && len(packageFile.WorkSpaces) == 0 {
		packageFile.WorkSpaces, err = readPnpmWorkspacePatterns(projectRoot)
		if err != nil {
			return project, err
		}
	}

	project.PackageFileData = packageFile
	project.WorkSpacesPackageFileData, project.SkippedFolders = findWorkspaces(projectRoot, project, packageFile.WorkSpaces)

	return project, nil
}

// readPnpmWorkspacePatterns reads the package patterns in pnpm-workspace.yaml.
func readPnpmWorkspacePatterns(root *os.Root) ([]string, error) {
	data, err := root.ReadFile("pnpm-workspace.yaml")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Packages []string `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parsing pnpm-workspace.yaml: %w", err)
	}
	return manifest.Packages, nil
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

package workspace

import (
	"log"
	"sort"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/properties"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/resolver"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	sbomTypes "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js"
	semver "github.com/CodeClarityCE/utility-node-semver"
)

func Build(lockFile types.LockFileInformation, projectInformation types.ProjectInformation) map[string]sbomTypes.WorkSpace {
	packageFile := projectInformation.PackageFileData
	results := map[string]sbomTypes.WorkSpace{}

	// The root keeps every lockfile package, so none goes unanalyzed.
	results[properties.DEFAULT_WORKSPACE_CHARACTER] = buildWorkspace(lockFile, packageFile, properties.DEFAULT_WORKSPACE_CHARACTER, false)

	// If no workspaces then return
	if len(packageFile.WorkSpaces) == 0 {
		return results
	}

	// Build graph for each workspace
	for name := range projectInformation.WorkSpacesPackageFileData {
		workspacePackageFile := projectInformation.WorkSpacesPackageFileData[name]
		results[name] = buildWorkspace(lockFile, workspacePackageFile, name, true)
	}
	return results
}

// buildWorkspace builds one workspace's graph. With onlyReached it keeps just the
// packages its own dependencies reach, so memory does not grow with every workspace.
func buildWorkspace(lockFile types.LockFileInformation, packageFile types.PackageFile, workspacePath string, onlyReached bool) sbomTypes.WorkSpace {
	workspace := sbomTypes.WorkSpace{
		Dependencies: make(map[string]map[string]sbomTypes.Versions),
		Start:        sbomTypes.Start{},
	}

	workspace.Start.DevDependencies = startDependencies(lockFile, workspacePath, packageFile.DevDependencies)
	workspace.Start.Dependencies = startDependencies(lockFile, workspacePath, packageFile.Dependencies)

	// Sort so the same lockfile always gives the same SBOM.
	sortStartDependencies(workspace.Start.Dependencies)
	sortStartDependencies(workspace.Start.DevDependencies)

	if onlyReached {
		for name, versions := range reachedPackages(lockFile, workspace.Start) {
			workspace.Dependencies[name] = make(map[string]sbomTypes.Versions, len(versions))
			for version := range versions {
				if info, ok := lockFile.Dependencies[name][version]; ok {
					workspace.Dependencies[name][version] = newVersions(name, version, info)
				}
			}
		}
	} else {
		for name, versions := range lockFile.Dependencies {
			workspace.Dependencies[name] = make(map[string]sbomTypes.Versions, len(versions))
			for version, info := range versions {
				workspace.Dependencies[name][version] = newVersions(name, version, info)
			}
		}
	}

	workspace = tagDevDependencies(workspace)
	if lockFile.DevFlags {
		workspace = applyLockfileDevFlags(lockFile, workspace)
	}
	workspace = fillImportPaths(workspace)

	return workspace
}

// newVersions starts a workspace entry from a lockfile package; the tags are filled later.
func newVersions(name, version string, info types.Versions) sbomTypes.Versions {
	return sbomTypes.Versions{
		Key:          name + properties.VERSION_SEPERATOR + version,
		Requires:     info.Requires,
		Dependencies: info.Dependencies,
		Optional:     info.Optional,
		Bundled:      info.Bundled,
		Dev:          info.Dev,
	}
}

// reachedPackages lists the lockfile names and versions reachable from the starts.
// A name is listed even when the version is missing, as the tagging expects its map.
func reachedPackages(lockFile types.LockFileInformation, start sbomTypes.Start) map[string]map[string]bool {
	reached := map[string]map[string]bool{}
	var visit func(name, version string)
	visit = func(name, version string) {
		versions, ok := lockFile.Dependencies[name]
		if !ok || reached[name][version] {
			return
		}
		if reached[name] == nil {
			reached[name] = map[string]bool{}
		}
		reached[name][version] = true
		for childName, childVersion := range versions[version].Dependencies {
			visit(childName, childVersion)
		}
	}
	for _, dep := range start.Dependencies {
		visit(dep.Name, dep.Version)
	}
	for _, dep := range start.DevDependencies {
		visit(dep.Name, dep.Version)
	}
	return reached
}

// startDependencies returns the installed version of each declared dependency.
// If the lockfile does not record it, it uses the highest matching version.
func startDependencies(lockFile types.LockFileInformation, workspacePath string, declared map[string]string) []sbomTypes.WorkSpaceDependency {
	var starts []sbomTypes.WorkSpaceDependency
	for name, constraint := range declared {
		if lockFile.ResolveDirect != nil {
			if realName, version, ok := lockFile.ResolveDirect(workspacePath, name, constraint); ok {
				if _, inLockfile := lockFile.Dependencies[realName][version]; inLockfile {
					starts = append(starts, sbomTypes.WorkSpaceDependency{Name: realName, Version: version, Constraint: constraint})
					continue
				}
			}
		}
		versions, exists := lockFile.Dependencies[name]
		if !exists {
			continue
		}
		if _, err := semver.ParseConstraint(constraint); err != nil {
			log.Println("Error parsing constraint", err)
			continue
		}
		if version, ok := resolver.HighestSatisfying(versions, constraint); ok {
			starts = append(starts, sbomTypes.WorkSpaceDependency{Name: name, Version: version, Constraint: constraint})
		}
	}
	return starts
}

func sortStartDependencies(deps []sbomTypes.WorkSpaceDependency) {
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
}

func tagDevDependencies(workspace sbomTypes.WorkSpace) sbomTypes.WorkSpace {
	// Each traversal has its own visited set, so a package reached by both is tagged both.
	devSeen := map[string]bool{}
	for _, start := range workspace.Start.DevDependencies {
		workspace = tagDirect(workspace, start, func(v *sbomTypes.Versions) { v.Dev = true }, devSeen)
	}
	prodSeen := map[string]bool{}
	for _, start := range workspace.Start.Dependencies {
		workspace = tagDirect(workspace, start, func(v *sbomTypes.Versions) { v.Prod = true }, prodSeen)
	}
	return workspace
}

// applyLockfileDevFlags trusts the lockfile when it marks a package dev-only.
func applyLockfileDevFlags(lockFile types.LockFileInformation, workspace sbomTypes.WorkSpace) sbomTypes.WorkSpace {
	for name, versions := range lockFile.Dependencies {
		for version, info := range versions {
			if pkg, ok := workspace.Dependencies[name][version]; ok && info.Dev && pkg.Prod {
				pkg.Prod = false
				workspace.Dependencies[name][version] = pkg
			}
		}
	}
	return workspace
}

func tagDirect(workspace sbomTypes.WorkSpace, start sbomTypes.WorkSpaceDependency, tag func(*sbomTypes.Versions), seen map[string]bool) sbomTypes.WorkSpace {
	info := workspace.Dependencies[start.Name][start.Version]
	tag(&info)
	info.Direct = true
	workspace.Dependencies[start.Name][start.Version] = info
	return tagReachable(workspace, start.Name, start.Version, tag, seen)
}

// tagReachable tags every package below name@version, visiting each one once.
func tagReachable(workspace sbomTypes.WorkSpace, name, version string, tag func(*sbomTypes.Versions), seen map[string]bool) sbomTypes.WorkSpace {
	key := name + properties.VERSION_SEPERATOR + version
	if seen[key] {
		return workspace
	}
	seen[key] = true
	for childName, childVersion := range workspace.Dependencies[name][version].Dependencies {
		child := workspace.Dependencies[childName][childVersion]
		tag(&child)
		child.Transitive = true
		workspace.Dependencies[childName][childVersion] = child
		workspace = tagReachable(workspace, childName, childVersion, tag, seen)
	}
	return workspace
}

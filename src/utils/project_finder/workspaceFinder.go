package project_finder

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	packageManager "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
)

// The reasons shown for a workspace that is not analyzed.
const (
	notAFolder         = "the workspace is not a folder"
	unreadableFolder   = "the folder could not be read"
	unreadableManifest = "package.json could not be read"
	outsideProject     = "the workspace is outside the project"
	unsupportedPattern = "the workspace pattern is not supported"
	tooManyFolders     = "the workspace patterns match too many folders, so some were not searched"
)

const (
	// What a workspace search may cost: one unit per byte compared or read.
	searchBudget = 500_000_000
	// What opening a file or folder costs, for each folder in its path.
	openCost = 500
)

// Folders that are never searched for workspaces.
var ignoredFolders = []string{".git", "node_modules", ".yarn"}

// budget limits the time spent on a project's workspace patterns.
// It counts work, not seconds, so the same project always gives the same result.
type budget int

// spend uses up part of the budget and returns false once nothing is left.
func (b *budget) spend(cost int) bool {
	*b = max(0, *b-budget(cost))
	return *b > 0
}

// workspaceFinder finds the workspaces of a project the way its package manager does.
type workspaceFinder struct {
	// Every read goes through root, so it stays inside the project.
	root      *os.Root
	npm       bool
	yarnBerry bool
	yarnV1    bool
	// Whether a wildcard in an exclusion matches a name starting with a dot. Not in pnpm.
	excludeHidden bool
	limit         budget
	found         map[string]types.PackageFile
	visited       map[string]bool
	skipped       []types.SkippedFolder
	reported      map[string]bool
}

// findWorkspaces reads the workspaces matched by the patterns.
func findWorkspaces(root *os.Root, project types.ProjectInformation, patterns []string) (map[string]types.PackageFile, []types.SkippedFolder) {
	finder := workspaceFinder{
		root:          root,
		npm:           project.PackageManager == packageManager.NPM,
		limit:         searchBudget,
		found:         map[string]types.PackageFile{},
		visited:       map[string]bool{".": true},
		reported:      map[string]bool{},
		excludeHidden: project.PackageManager != packageManager.PNPM,
	}
	if project.PackageManager == packageManager.YARN {
		lockFile, _ := root.ReadFile("yarn.lock")
		finder.yarnV1 = bytes.Contains(lockFile, []byte("yarn lockfile v1"))
		finder.yarnBerry = !finder.yarnV1
	}
	if project.PackageManager == packageManager.PNPM {
		patterns = append(slices.Clone(patterns), "!**/bower_components/**")
	}
	finder.find(".", patterns)
	if finder.limit == 0 {
		finder.skip(".", tooManyFolders)
	}
	return finder.found, finder.skipped
}

// find reads the workspaces matched by patterns that are relative to folder.
func (f *workspaceFinder) find(folder string, texts []string) {
	included, excluded := f.parsePatterns(folder, texts)

	// Search once for all the patterns that start in the same folder.
	var bases []string
	byBase := map[string][]pattern{}
	for _, include := range included {
		names := []string{"."}
		for _, part := range include {
			if !part.literal {
				break
			}
			names = append(names, part.text)
		}
		base := path.Join(names...)
		if byBase[base] == nil {
			bases = append(bases, base)
		}
		byBase[base] = append(byBase[base], include)
	}
	for _, base := range bases {
		if slices.ContainsFunc(strings.Split(base, "/"), isIgnored) {
			continue
		}
		f.search(base, true,
			advanceAll(start(byBase[base]), base, false, &f.limit),
			advanceAll(start(excluded), base, f.excludeHidden, &f.limit))
	}
}

// search reads folder if it is a workspace, then searches the folders below it.
// In yarn 2 and later, a pattern with a wildcard never matches the folder it starts from.
func (f *workspaceFinder) search(folder string, isBase bool, included, excluded []state) {
	matched := slices.ContainsFunc(included, func(s state) bool {
		startsHere := isBase && f.yarnBerry && !s.pattern.isLiteral()
		return s.next == len(*s.pattern) && !startsHere
	})
	if matched && !accepts(excluded) {
		f.addWorkspace(folder, true)
	}
	if acceptsAllBelow(excluded) || !slices.ContainsFunc(included, func(s state) bool { return s.next < len(*s.pattern) }) {
		return
	}
	for _, entry := range f.readFolder(folder) {
		name := entry.Name()
		if isIgnored(name) {
			continue
		}
		includedBelow := advance(included, name, false, &f.limit)
		if len(includedBelow) == 0 {
			continue
		}
		excludedBelow := advance(excluded, name, f.excludeHidden, &f.limit)
		if f.limit == 0 {
			return
		}
		below := path.Join(folder, name)
		if entry.IsDir() {
			f.search(below, false, includedBelow, excludedBelow)
		} else if entry.Type()&fs.ModeSymlink != 0 && accepts(includedBelow) && !accepts(excludedBelow) {
			// A link can be a workspace, but searching below it might never end.
			f.addWorkspace(below, false)
		}
	}
}

// readFolder returns the entries of a folder, sorted by name.
func (f *workspaceFinder) readFolder(folder string) []fs.DirEntry {
	if !f.spendOpen(folder) {
		return nil
	}
	info, err := f.root.Stat(folder)
	if err == nil && !info.IsDir() {
		err = syscall.ENOTDIR
	}
	var entries []fs.DirEntry
	if err == nil {
		var opened *os.File
		if opened, err = f.root.Open(folder); err == nil {
			entries, err = opened.ReadDir(-1)
			_ = opened.Close()
		}
	}
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, syscall.ENOTDIR):
		f.skip(folder, notAFolder)
	default:
		f.skip(folder, unreadableFolder)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	return entries
}

// addWorkspace reads the package.json of a matched folder. A folder without one is not a workspace.
// isFolder is false for a link, which may lead to a file.
func (f *workspaceFinder) addWorkspace(folder string, isFolder bool) {
	if f.visited[folder] || !f.spendOpen(folder) {
		return
	}
	f.visited[folder] = true
	manifest, err := readPackageFile(f.root, path.Join(folder, "package.json"), &f.limit)
	switch {
	case f.limit == 0, errors.Is(err, fs.ErrNotExist):
		return
	case errors.Is(err, syscall.ENOTDIR):
		if isFolder {
			f.skip(folder, notAFolder)
		}
		return
	case err != nil:
		f.skip(folder, unreadableManifest)
		return
	}
	f.found[folder] = manifest

	// In yarn 2 and later, a workspace can list its own workspaces.
	if f.yarnBerry && len(manifest.WorkSpaces) > 0 && !f.hasLink(folder) {
		f.find(folder, manifest.WorkSpaces)
	}
}

// hasLink reports whether a folder is reached through a symbolic link.
func (f *workspaceFinder) hasLink(folder string) bool {
	for ; folder != "."; folder = path.Dir(folder) {
		if info, err := f.root.Lstat(folder); err != nil || info.Mode()&fs.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func (f *workspaceFinder) spendOpen(folder string) bool {
	return f.limit.spend(openCost * (2 + strings.Count(folder, "/")))
}

// skip reports a folder or pattern that is not analyzed, with the first reason found.
func (f *workspaceFinder) skip(folder, reason string) {
	if f.reported[folder] {
		return
	}
	f.reported[folder] = true
	log.Printf("Skipped workspace %q: %s", folder, reason)
	f.skipped = append(f.skipped, types.SkippedFolder{Path: folder, Reason: reason})
}

// parsePatterns reads patterns that are relative to folder. Those starting with "!" are returned as excluded.
func (f *workspaceFinder) parsePatterns(folder string, texts []string) (kept, excluded []pattern) {
	type includedPattern struct {
		pattern pattern
		slash   bool
	}
	var included []includedPattern
	// An exclusion ending in "/" only cancels or removes a pattern ending in "/" in npm.
	type exclusion struct {
		patterns []pattern
		slash    bool
	}
	var exclusions []exclusion
	for _, text := range texts {
		if f.yarnV1 && strings.HasPrefix(text, "!") {
			// Yarn 1 has no exclusions, and a pattern starting with "!" matches nothing.
			continue
		}
		body := strings.TrimLeft(text, "!")
		negated := (len(text)-len(body))%2 == 1
		if negated && !f.npm && strings.HasPrefix(body, "(") {
			// Outside npm, "!(a|b)" is an extended glob, not an exclusion.
			body, negated = "!"+body, false
		}
		if negated && (f.npm || f.yarnBerry) && ignoresExclusion(body, f.npm) {
			continue
		}
		slash := strings.HasSuffix(body, "/")
		parsed, reason := f.parsePattern(folder, body)
		if reason != "" {
			if f.limit > 0 && (!negated || reason != outsideProject) {
				f.skip(relativePattern(folder, text), reason)
			}
			continue
		}
		if negated {
			for i, exclude := range parsed {
				if f.yarnBerry && !slash && exclude[len(exclude)-1].literal {
					// Yarn 2 and later do not search below a folder excluded by name.
					parsed[i] = append(exclude, anyDepth)
				}
			}
			exclusions = append(exclusions, exclusion{parsed, slash})
			continue
		}
		if f.npm {
			// In npm, a pattern cancels the exclusions before it that match it.
			exclusions = slices.DeleteFunc(exclusions, func(e exclusion) bool {
				return (slash || !e.slash) && slices.ContainsFunc(parsed, func(p pattern) bool { return f.matchesPattern(e.patterns, p) })
			})
		}
		for _, include := range parsed {
			included = append(included, includedPattern{include, slash})
		}
	}
	for _, e := range exclusions {
		excluded = append(excluded, e.patterns...)
	}
	for _, include := range included {
		// npm drops a pattern that an exclusion matches.
		if !f.npm || !slices.ContainsFunc(exclusions, func(e exclusion) bool {
			return (include.slash || !e.slash) && f.matchesPattern(e.patterns, include.pattern)
		}) {
			kept = append(kept, include.pattern)
		}
	}
	return kept, excluded
}

// ignoresExclusion reports whether npm's or yarn's glob ignores an exclusion: it then has no effect.
func ignoresExclusion(body string, npm bool) bool {
	if strings.HasPrefix(body, "./") {
		body = body[1:]
	}
	body = strings.TrimLeft(body, "/")
	return (npm && strings.HasPrefix(body, "!")) || slices.Contains(strings.Split(strings.TrimSuffix(body, "/"), "/"), ".")
}

// matchesPattern reports whether an exclusion matches a pattern read as a path, as npm does.
func (f *workspaceFinder) matchesPattern(exclusions []pattern, candidate pattern) bool {
	states := start(exclusions)
	for _, part := range candidate {
		states = advance(states, part.text, false, &f.limit)
	}
	return accepts(states)
}

// parsePattern reads one pattern, or returns the reason it is not searched.
func (f *workspaceFinder) parsePattern(folder, text string) (parsed []pattern, reason string) {
	if f.npm {
		text = strings.TrimLeft(strings.ReplaceAll(text, "\\", "/"), "/")
	}
	if strings.HasPrefix(text, "/") {
		return nil, outsideProject
	}
	if len(text) > maxPatternLength {
		return nil, unsupportedPattern
	}
	expanded, ok := expandBraces(text, &f.limit)
	if !ok {
		return nil, unsupportedPattern
	}
	for _, text := range expanded {
		var current pattern
		if folder != "." {
			current = literalPattern(folder)
		}
		for part := range strings.SplitSeq(text, "/") {
			last := len(current) - 1
			switch {
			case part == "" || part == ".":
			case part == ".." && last < 0:
				return nil, outsideProject
			case part == ".." && !current[last].literal:
				return nil, unsupportedPattern
			case part == "..":
				current = current[:last]
			case part == anyDepth.text && last >= 0 && current[last].text == part:
				// "**/**" is the same as "**".
			default:
				parsedPart, ok := parseSegment(part)
				if !ok {
					return nil, unsupportedPattern
				}
				current = append(current, parsedPart)
			}
		}
		// An empty pattern is the project itself, which is always analyzed.
		if len(current) > 0 {
			parsed = append(parsed, current)
		}
	}
	return parsed, ""
}

// relativePattern returns a workspace's pattern as seen from the project folder.
func relativePattern(folder, text string) string {
	if strings.HasPrefix(text, "/") {
		return text
	}
	return path.Join(folder, text)
}

func isIgnored(name string) bool {
	return slices.Contains(ignoredFolders, name)
}

// readPackageFile reads a package.json inside the project, which may start with a byte order mark.
func readPackageFile(root *os.Root, name string, limit *budget) (types.PackageFile, error) {
	var packageFile types.PackageFile
	info, err := root.Stat(name)
	if err != nil {
		return packageFile, err
	}
	if !info.Mode().IsRegular() {
		return packageFile, errors.New(name + " is not a file")
	}
	if limit != nil && !limit.spend(int(info.Size())) {
		return packageFile, errors.New(name + " is over the limit")
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return packageFile, err
	}
	err = json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &packageFile)
	return packageFile, err
}

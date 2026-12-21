package project_finder

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	packageManager "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/utils/file"
)

// The reasons shown for a workspace that is not analyzed.
const (
	notAFolder         = "the workspace is not a folder"
	unreadableFolder   = "the folder could not be read"
	unreadableManifest = "package.json could not be read"
	outsideProject     = "the workspace is outside the project"
	unsupportedPattern = "the workspace pattern is not supported"
	tooManyFolders     = "the workspace patterns match too many folders, so some were not searched"
	tooManyPatterns    = "the project lists too many workspace patterns, so this one and those after it were not read"
	tooManyBraces      = "the braces in the workspace pattern give too many patterns"
)

const (
	// What a workspace search may cost: about one unit per byte compared.
	searchBudget = 1_000_000_000
	// What opening a file or folder costs, for each folder in its path.
	openCost = 2500
	// What reading one entry of a folder costs.
	entryCost = 200
	// What reading one byte of a package.json costs.
	byteCost = 4
	// The most workspace patterns read in a project, after expanding braces,
	// and the most folder names in all of them.
	maxPatterns = 10_000
	maxSegments = 200_000
	// The most positions in patterns tracked at once, across the folders being searched.
	maxLiveStates = 1_000_000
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

// exhaust uses up the whole budget.
func (b *budget) exhaust() {
	*b = 0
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
	// The bytes of workspace package.json files read so far, and the most read in all.
	manifestBytes int64
	manifestLimit int64
	found         map[string]types.PackageFile
	visited       map[string]bool
	skipped       []types.SkippedFolder
	reported      map[string]bool
	// The last folder listed, kept because nested workspaces often list the same one.
	lastFolder  string
	lastEntries []fs.DirEntry
	// Whether each folder checked is reached through a symbolic link.
	linked map[string]bool
	// Workspaces whose own workspace patterns are still to be searched, in yarn 2 and later.
	nested []string
	// Patterns and their folder names read so far, and positions in them kept for the folders being searched.
	patterns   int
	segments   int
	liveStates int
}

// findWorkspaces reads the workspaces matched by the patterns.
func findWorkspaces(root *os.Root, project types.ProjectInformation, patterns types.WorkspacesField) (map[string]types.PackageFile, []types.SkippedFolder) {
	return newWorkspaceFinder(root, project, searchBudget).findAll(patterns)
}

func newWorkspaceFinder(root *os.Root, project types.ProjectInformation, limit budget) *workspaceFinder {
	finder := &workspaceFinder{
		root:          root,
		npm:           project.PackageManager == packageManager.NPM,
		limit:         limit,
		manifestLimit: file.WorkspacePackageFilesLimit,
		found:         map[string]types.PackageFile{},
		visited:       map[string]bool{".": true},
		reported:      map[string]bool{},
		linked:        map[string]bool{".": false},
		excludeHidden: project.PackageManager != packageManager.PNPM,
	}
	if project.PackageManager == packageManager.YARN {
		finder.yarnV1 = bytes.Contains(readHead(root, "yarn.lock"), []byte("yarn lockfile v1"))
		finder.yarnBerry = !finder.yarnV1
	}
	return finder
}

// findAll reads the workspaces matched by the project's patterns.
func (f *workspaceFinder) findAll(patterns types.WorkspacesField) (map[string]types.PackageFile, []types.SkippedFolder) {
	if !f.excludeHidden {
		// pnpm never searches bower_components.
		patterns = append(slices.Clone(patterns), types.WorkspacePattern{Text: "!**/bower_components/**"})
	}
	f.find(".", patterns)
	// Nested workspaces are searched after the search that found them, so no folder listing is held meanwhile.
	for i := 0; i < len(f.nested) && f.limit > 0; i++ {
		f.find(f.nested[i], f.found[f.nested[i]].WorkSpaces)
	}
	if f.limit == 0 {
		f.skip(".", tooManyFolders)
	}
	return f.found, f.skipped
}

// listedPattern is a pattern to search, and whether it was written with a trailing "/".
type listedPattern struct {
	pattern pattern
	slash   bool
}

// exclusions are the patterns starting with "!".
type exclusions struct {
	all []pattern
	// Those written with a trailing "/", the only ones that exclude such a pattern without wildcards in yarn 2 and later.
	withSlash []pattern
	// In yarn 2 and later, those that also exclude the folders below a folder reached in a search.
	pruning []pattern
}

// find reads the workspaces matched by patterns that are relative to folder.
func (f *workspaceFinder) find(folder string, entries types.WorkspacesField) {
	included, excluded := f.parsePatterns(folder, entries)

	// Search once for all the patterns that start in the same folder.
	// fast-glob, used by yarn 2 and later, matches patterns without wildcards on their own.
	type group struct {
		base           string
		literal, slash bool
	}
	var groups []group
	byGroup := map[group][]pattern{}
	for _, include := range included {
		names := []string{"."}
		for _, part := range include.pattern {
			if !part.literal {
				break
			}
			names = append(names, part.text)
		}
		key := group{base: path.Join(names...)}
		if f.yarnBerry && include.pattern.isLiteral() {
			key.literal, key.slash = true, include.slash
		}
		if byGroup[key] == nil {
			groups = append(groups, key)
		}
		byGroup[key] = append(byGroup[key], include.pattern)
	}
	// fast-glob searches every pattern with wildcards from the listing folder
	// when one of them has a wildcard right there. Otherwise each starts where its wildcards do.
	fromFolder := slices.ContainsFunc(byGroup[group{base: folder}], func(p pattern) bool { return !p.isLiteral() })
	for _, key := range groups {
		if f.limit == 0 {
			return
		}
		if slices.ContainsFunc(strings.Split(key.base, "/"), isIgnored) {
			continue
		}
		excludedPatterns := excluded.all
		if key.slash {
			excludedPatterns = excluded.withSlash
		}
		var pruning []state
		if !key.literal {
			// A search prunes below the excluded folders it reaches, but not above where it starts.
			searchFrom := key.base
			if fromFolder {
				searchFrom = folder
			}
			pruning = advanceAll(start(excluded.pruning, &f.limit), searchFrom, f.excludeHidden, &f.limit)
			below, isBelow := strings.CutPrefix(key.base, searchFrom+"/")
			if searchFrom == "." && key.base != "." {
				below, isBelow = key.base, true
			}
			if isBelow {
				if pruning = advanceAll(pruning, below, f.excludeHidden, &f.limit); accepts(pruning) {
					continue
				}
			}
		}
		includedHere := advanceAll(start(byGroup[key], &f.limit), key.base, false, &f.limit)
		excludedHere := advanceAll(start(excludedPatterns, &f.limit), key.base, f.excludeHidden, &f.limit)
		f.search(key.base, !fromFolder, includedHere, excludedHere, pruning)
	}
}

// search reads folder if it is a workspace, then searches the folders below it.
// In yarn 2 and later, a pattern with a wildcard never matches the folder its search starts from.
func (f *workspaceFinder) search(folder string, isStart bool, included, excluded, pruning []state) {
	// The states of each folder being searched are kept until it is done.
	kept := len(included) + len(excluded) + len(pruning)
	f.liveStates += kept
	defer func() { f.liveStates -= kept }()
	if f.liveStates > maxLiveStates {
		f.limit.exhaust()
	}
	if f.limit == 0 {
		return
	}

	matched := slices.ContainsFunc(included, func(s state) bool {
		startsHere := isStart && f.yarnBerry && !s.pattern.isLiteral()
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
		var excludedBelow, pruningBelow []state
		if len(includedBelow) > 0 {
			excludedBelow = advance(excluded, name, f.excludeHidden, &f.limit)
			pruningBelow = advance(pruning, name, f.excludeHidden, &f.limit)
		}
		if f.limit == 0 {
			return
		}
		if len(includedBelow) == 0 || accepts(pruningBelow) {
			continue
		}
		below := path.Join(folder, name)
		if entry.IsDir() {
			f.search(below, false, includedBelow, excludedBelow, pruningBelow)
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
	if folder == f.lastFolder && f.lastEntries != nil {
		// Charged as if read again, so the result doesn't depend on the order of searches.
		if !f.limit.spend(entryCost * len(f.lastEntries)) {
			return nil
		}
		return f.lastEntries
	}
	// O_DIRECTORY refuses anything but a folder, without waiting on a pipe.
	var entries []fs.DirEntry
	opened, err := f.root.OpenFile(folder, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err == nil {
		entries, err = opened.ReadDir(-1)
		_ = opened.Close()
	}
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, syscall.ENOTDIR):
		f.skip(folder, notAFolder)
	default:
		f.skip(folder, unreadableFolder)
	}
	if !f.limit.spend(entryCost * len(entries)) {
		return nil
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	f.lastFolder, f.lastEntries = folder, entries
	return entries
}

// addWorkspace reads the package.json of a matched folder. A folder without one is not a workspace.
// isFolder is false for a link, which may lead to a file.
func (f *workspaceFinder) addWorkspace(folder string, isFolder bool) {
	if f.visited[folder] || !f.spendOpen(folder) {
		return
	}
	f.visited[folder] = true
	if f.manifestBytes >= f.manifestLimit {
		f.skip(folder, manifestsTooLarge(f.manifestLimit))
		return
	}
	manifest, size, err := readPackageFile(f.root, path.Join(folder, "package.json"), &f.limit)
	f.manifestBytes += size
	var tooLarge *file.TooLargeError
	switch {
	case f.limit == 0, errors.Is(err, fs.ErrNotExist):
		return
	case errors.Is(err, syscall.ENOTDIR):
		if isFolder {
			f.skip(folder, notAFolder)
		}
		return
	case errors.As(err, &tooLarge):
		f.skip(folder, "its package.json is over the "+file.FormatSize(tooLarge.Limit)+" limit")
		return
	case err != nil:
		f.skip(folder, unreadableManifest)
		return
	}
	if f.manifestBytes > f.manifestLimit {
		f.skip(folder, manifestsTooLarge(f.manifestLimit))
		return
	}
	f.found[folder] = manifest

	// In yarn 2 and later, a workspace can list its own workspaces.
	if f.yarnBerry && len(manifest.WorkSpaces) > 0 && !f.hasLink(folder) {
		f.nested = append(f.nested, folder)
	}
}

// hasLink reports whether a folder is reached through a symbolic link.
func (f *workspaceFinder) hasLink(folder string) bool {
	if linked, ok := f.linked[folder]; ok {
		return linked
	}
	if !f.spendOpen(folder) {
		return true
	}
	info, err := f.root.Lstat(folder)
	linked := err != nil || info.Mode()&fs.ModeSymlink != 0 || f.hasLink(path.Dir(folder))
	f.linked[folder] = linked
	return linked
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
func (f *workspaceFinder) parsePatterns(folder string, entries types.WorkspacesField) (kept []listedPattern, excluded exclusions) {
	var included []listedPattern
	// The exclusions as listed. In npm, one ending in "/" only cancels or removes a pattern ending in "/".
	type exclusion struct {
		patterns []pattern
		slash    bool
	}
	var negations []exclusion
	seen := map[types.WorkspacePattern]bool{}
	for _, entry := range entries {
		if f.limit == 0 {
			return nil, exclusions{}
		}
		if seen[entry] {
			continue
		}
		seen[entry] = true
		text := entry.Text
		if f.patterns >= maxPatterns {
			f.skip(asWritten(folder, entry), tooManyPatterns)
			break
		}
		f.patterns++
		if entry.NotText {
			f.skip(asWritten(folder, entry), unsupportedPattern)
			continue
		}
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
		if reason == tooManyPatterns {
			f.skip(asWritten(folder, entry), reason)
			break
		}
		if reason != "" {
			if f.limit > 0 && (!negated || reason != outsideProject) {
				f.skip(asWritten(folder, entry), reason)
			}
			continue
		}
		if negated {
			negations = append(negations, exclusion{parsed, slash})
			if f.npm {
				// A pattern repeated after an exclusion can cancel it in npm.
				clear(seen)
			}
			continue
		}
		if f.npm {
			// In npm, a pattern cancels the exclusions before it that match it.
			negations = slices.DeleteFunc(negations, func(e exclusion) bool {
				return f.limit > 0 && (slash || !e.slash) && slices.ContainsFunc(parsed, func(p pattern) bool { return f.matchesPattern(e.patterns, p) })
			})
		}
		for _, include := range parsed {
			included = append(included, listedPattern{include, slash})
		}
	}
	for _, e := range negations {
		excluded.all = append(excluded.all, e.patterns...)
		if e.slash {
			excluded.withSlash = append(excluded.withSlash, e.patterns...)
		}
		for _, exclude := range e.patterns {
			if f.yarnBerry && !e.slash && exclude[len(exclude)-1].literal {
				excluded.pruning = append(excluded.pruning, exclude)
			}
		}
	}
	for _, include := range included {
		if f.limit == 0 {
			return nil, exclusions{}
		}
		// npm drops a pattern that an exclusion matches.
		if !f.npm || !slices.ContainsFunc(negations, func(e exclusion) bool {
			return f.limit > 0 && (include.slash || !e.slash) && f.matchesPattern(e.patterns, include.pattern)
		}) {
			kept = append(kept, include)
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
	states := start(exclusions, &f.limit)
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
	// The pattern itself was already counted.
	left := maxPatterns - f.patterns + 1
	expanded, reason := expandBraces(text, &f.limit, &left)
	if reason == tooManyPatterns {
		// Only this pattern is dropped: those after it may still fit.
		return nil, tooManyBraces
	}
	if reason != "" {
		return nil, reason
	}
	f.patterns = maxPatterns - left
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
		if f.segments += len(current); f.segments > maxSegments {
			return nil, tooManyPatterns
		}
		// An empty pattern is the project itself, which is always analyzed.
		if len(current) > 0 {
			parsed = append(parsed, current)
		}
	}
	return parsed, ""
}

// asWritten returns an entry as written, preceded by the folder of the package.json that lists it.
func asWritten(folder string, entry types.WorkspacePattern) string {
	if folder == "." || entry.NotText || strings.HasPrefix(entry.Text, "/") {
		return entry.Text
	}
	return folder + "/" + entry.Text
}

func isIgnored(name string) bool {
	return slices.Contains(ignoredFolders, name)
}

// readPackageFile reads a package.json inside the project, which may start with a byte order mark.
// It also returns the number of bytes read.
func readPackageFile(root *os.Root, name string, limit *budget) (types.PackageFile, int64, error) {
	var packageFile types.PackageFile
	info, err := root.Stat(name)
	if err != nil {
		return packageFile, 0, err
	}
	if !info.Mode().IsRegular() {
		return packageFile, 0, errors.New(name + " is not a file")
	}
	if limit != nil && !limit.spend(byteCost*int(info.Size())) {
		return packageFile, 0, errors.New(name + " is over the limit")
	}
	opened, err := root.Open(name)
	if err != nil {
		return packageFile, 0, err
	}
	defer opened.Close()
	data, err := file.ReadLimited(opened, name, file.PackageFileLimit)
	if err != nil {
		return packageFile, 0, err
	}
	err = json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &packageFile)
	return packageFile, int64(len(data)), err
}

// manifestsTooLarge is the reason a workspace is skipped once the package.json files read reach limit bytes.
func manifestsTooLarge(limit int64) string {
	return "the workspace package.json files are over the " + file.FormatSize(limit) + " limit in total, so this one was not analyzed"
}

// readHead returns the start of a file, where yarn writes its lockfile version.
func readHead(root *os.Root, name string) []byte {
	opened, err := root.Open(name)
	if err != nil {
		return nil
	}
	defer opened.Close()
	head := make([]byte, 1024)
	n, _ := io.ReadFull(opened, head)
	return head[:n]
}

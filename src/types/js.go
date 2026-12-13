package types

import (
	"bytes"
	"encoding/json"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
	boilerplates "github.com/CodeClarityCE/utility-boilerplates"
)

// WorkspacePattern is one entry of a project's workspace list.
type WorkspacePattern struct {
	Text string
	// NotText is true for an entry that is not a string; Text then shows it as written.
	NotText bool
}

// WorkspacesField is the npm/yarn `workspaces` key: a list of patterns (`["packages/*"]`)
// or the object form (`{"packages": ["packages/*"], "nohoist": [...]}`).
type WorkspacesField []WorkspacePattern

// WorkspacePatterns makes a workspace list from patterns.
func WorkspacePatterns(texts ...string) WorkspacesField {
	list := make(WorkspacesField, len(texts))
	for i, text := range texts {
		list[i] = WorkspacePattern{Text: text}
	}
	return list
}

// The longest shown text of a workspace entry that is not a string.
const maxShownLength = 100

// NotTextPattern makes an entry for a value that is not a string, shown in short.
func NotTextPattern(shown string) WorkspacePattern {
	if len(shown) > maxShownLength {
		shown = shown[:maxShownLength] + "..."
	}
	return WorkspacePattern{Text: shown, NotText: true}
}

func (w *WorkspacesField) UnmarshalJSON(data []byte) error {
	*w = nil
	if string(bytes.TrimSpace(data)) == "null" {
		return nil
	}
	// Each entry is decoded in place by WorkspacePattern.UnmarshalJSON.
	if json.Unmarshal(data, (*[]WorkspacePattern)(w)) == nil {
		return nil
	}
	*w = nil
	var object struct {
		Packages json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(data, &object) != nil {
		// Neither a list nor an object: one entry to report.
		*w = WorkspacesField{notTextEntry(data)}
	} else if object.Packages != nil && json.Unmarshal(object.Packages, (*[]WorkspacePattern)(w)) != nil {
		*w = WorkspacesField{notTextEntry(object.Packages)}
	}
	return nil
}

// UnmarshalJSON keeps a string as a pattern and anything else as an entry to report.
func (p *WorkspacePattern) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' && json.Unmarshal(data, &p.Text) == nil {
		p.NotText = false
		return nil
	}
	*p = notTextEntry(data)
	return nil
}

// notTextEntry is an entry to report, shown as compact JSON.
func notTextEntry(data []byte) WorkspacePattern {
	var compact bytes.Buffer
	if json.Compact(&compact, data) != nil {
		compact.Write(data)
	}
	return NotTextPattern(compact.String())
}

type PackageFile struct {
	Name                 string            `json:"name,omitempty"`
	Version              string            `json:"version,omitempty"`
	Description          string            `json:"description,omitempty"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	DevDependencies      map[string]string `json:"devDependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
	PeerDependencies     map[string]string `json:"peerDependencies,omitempty"`
	WorkSpaces           WorkspacesField   `json:"workspaces"`
}

// SkippedFolder is a workspace that was listed but not analyzed, and why.
type SkippedFolder = boilerplates.SkippedFolder

type ProjectInformation struct {
	RelativeLockFilePath      string
	RelativePackagePath       string
	LockFile                  string
	PackageFile               string
	PackageFileData           PackageFile
	PackageManager            packageManager.PACKAGE_MANAGER
	WorkSpaces                map[string]string
	WorkSpacesPackageFileData map[string]PackageFile
	SkippedFolders            []SkippedFolder
}

type Versions struct {
	Requires     map[string]string // Contains the constraints for the dependencies
	Dependencies map[string]string // Contains the exact versions of the dependencies
	Optional     bool
	Bundled      bool
	Dev          bool
	Scoped       bool
}

type LockFileInformation struct {
	PackageManager  packageManager.PACKAGE_MANAGER
	LockFileVersion int
	Dependencies    map[string]map[string]Versions
	// ResolveDirect returns the version the lockfile installed for a dependency
	// declared by a workspace ("." is the root). ok is false if it is not recorded.
	ResolveDirect func(workspacePath, name, constraint string) (realName, version string, ok bool)
	// DevFlags is true when the lockfile marks dev-only packages itself (npm v2+).
	DevFlags bool
}

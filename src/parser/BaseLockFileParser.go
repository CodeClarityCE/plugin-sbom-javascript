package parser

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/CodeClarityCE/plugin-sbom-javascript/src/types"
	packageManager "github.com/CodeClarityCE/plugin-sbom-javascript/src/types/sbom/js/packageManager"
	"github.com/CodeClarityCE/plugin-sbom-javascript/src/utils/file"
)

func ParseLockFile(projectInformation types.ProjectInformation) (types.LockFileInformation, error) {
	// Read the lock file data
	lockFile, err := os.Open(projectInformation.LockFile)
	if err != nil {
		return types.LockFileInformation{}, err
	}
	defer lockFile.Close()
	lockFileData, err := file.ReadLimited(lockFile, filepath.Base(projectInformation.LockFile), file.LockFileLimit)
	if err != nil {
		return types.LockFileInformation{}, err
	}

	// Determine the package manager and parse the lock file accordingly
	switch projectInformation.PackageManager {
	case packageManager.NPM:
		return parseNPM(lockFileData)
	case packageManager.YARN:
		parsed, err := parseYarn(lockFileData)
		if err != nil {
			return types.LockFileInformation{}, err
		}

		for dependency_name := range parsed.Dependencies {
			for version := range parsed.Dependencies[dependency_name] {
				if strings.Contains(version, "-use.local") {
					delete(parsed.Dependencies, dependency_name)
				}
			}
		}
		return parsed, err
	case packageManager.PNPM:
		return parsePNPM(lockFileData)
	default:
		return types.LockFileInformation{}, errors.New("unknown lock file type")
	}

}

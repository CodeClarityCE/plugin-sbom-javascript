package file

import (
	"fmt"
	"io"
)

// The most the plugin reads of each file it reads whole, so a huge file cannot
// use up the memory it runs with.
const (
	LockFileLimit      = 20 << 20
	PackageFileLimit   = 16 << 20
	PnpmWorkspaceLimit = 1 << 20
	// All the workspace package.json files together.
	WorkspacePackageFilesLimit = 64 << 20
)

// TooLargeError is returned for a file over its limit.
type TooLargeError struct {
	Name  string
	Limit int64
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("%s is over the %s limit", e.Name, FormatSize(e.Limit))
}

// ReadLimited reads r whole, or fails with a TooLargeError past limit bytes.
func ReadLimited(r io.Reader, name string, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &TooLargeError{Name: name, Limit: limit}
	}
	return data, nil
}

// FormatSize writes a whole number of MB, or of KB below one MB.
func FormatSize(size int64) string {
	if size >= 1<<20 {
		return fmt.Sprintf("%d MB", size>>20)
	}
	return fmt.Sprintf("%d KB", size>>10)
}

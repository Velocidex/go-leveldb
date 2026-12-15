package parser

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// OSStore implements Store backed by a local filesystem directory confined via
// os.Root to prevent symlink escapes and path traversal. ListFiles filters
// entries to regular files without following links, and Open verifies regular
// file mode on the opened descriptor.
type OSStore struct {
	root *os.Root
}

// OpenOSStore opens a read-only OSStore rooted at dir. Callers should call Close
// when finished.
func OpenOSStore(dir string) (*OSStore, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &OSStore{root: root}, nil
}

// Close releases the underlying os.Root handle.
func (s *OSStore) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	return s.root.Close()
}

func isSafeFlatName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\:`+"\x00") {
		return false
	}
	return true
}

// ListFiles returns regular files directly inside the rooted directory,
// skipping subdirectories, symlinks, FIFOs, and special files.
func (s *OSStore) ListFiles() ([]FileEntry, error) {
	if s == nil || s.root == nil {
		return nil, errors.New("leveldb: OSStore is closed")
	}
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return nil, err
	}
	out := make([]FileEntry, 0, len(entries))
	for _, de := range entries {
		name := de.Name()
		if !isSafeFlatName(name) {
			continue
		}
		// Reject symlinks, directories, FIFOs, sockets, and devices without following links.
		if !de.Type().IsRegular() {
			continue
		}
		info, err := de.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, FileEntry{
			Name: name,
			Size: info.Size(),
		})
	}
	return out, nil
}

// Open opens a single regular file within the rooted directory.
func (s *OSStore) Open(name string) (FileHandle, int64, error) {
	if s == nil || s.root == nil {
		return nil, 0, errors.New("leveldb: OSStore is closed")
	}
	if !isSafeFlatName(name) {
		return nil, 0, errors.New("leveldb: invalid store filename")
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, errors.New("leveldb: refusing to open non-regular file")
	}
	return f, info.Size(), nil
}

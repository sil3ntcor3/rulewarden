// Package archive implements the rulewarden backup archive: a tar stream whose
// first member is a JSON manifest listing every other member with its size and
// SHA-256. It is a leaf package and imports no other rulewarden package.
package archive

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// FormatVersion is the archive format written by this build.
const FormatVersion = 1

// ManifestName is the name of the first tar member.
const ManifestName = "manifest.json"

// Well-known member names.
const (
	MemberDB            = "web/rulewarden.db"
	MemberLastConfirmed = "executor/last-confirmed.rules"
	MemberOutcomes      = "executor/outcomes.json"
)

// Size limits enforced by Extract.
const (
	MaxManifestBytes = 1 << 20
	MaxMemberBytes   = 16 << 30
)

// ErrCorrupt means the archive is malformed, truncated or tampered with.
var ErrCorrupt = errors.New("archive: corrupt")

// ErrFormatTooNew means the archive was made by a newer rulewarden.
var ErrFormatTooNew = errors.New("archive: made by a newer rulewarden")

// Entry describes one member in the manifest. SHA256 is lowercase hex.
type Entry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the archive's table of contents.
type Manifest struct {
	FormatVersion     int       `json:"format_version"`
	CreatedAt         time.Time `json:"created_at"`
	RulewardenVersion string    `json:"rulewarden_version"`
	SchemaVersion     int       `json:"schema_version"`
	Members           []Entry   `json:"members"`
}

// Member is a named source of bytes. Open is called twice by Write.
type Member struct {
	Name string
	Open func() (io.ReadCloser, error)
}

func corrupt(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrCorrupt, fmt.Sprintf(format, a...))
}

func validName(name string) bool {
	return name != "" && name != ManifestName && !strings.HasPrefix(name, "/") &&
		!strings.Contains(name, "..") && !strings.ContainsRune(name, 0)
}

func hashMember(m Member) (Entry, error) {
	rc, err := m.Open()
	if err != nil {
		return Entry{}, fmt.Errorf("archive: open %s: %w", m.Name, err)
	}
	defer func() { _ = rc.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return Entry{}, fmt.Errorf("archive: read %s: %w", m.Name, err)
	}
	return Entry{Name: m.Name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func streamMember(tw *tar.Writer, m Member, e Entry, created time.Time) error {
	rc, err := m.Open()
	if err != nil {
		return fmt.Errorf("archive: open %s: %w", m.Name, err)
	}
	defer func() { _ = rc.Close() }()
	hdr := &tar.Header{
		Typeflag: tar.TypeReg, Name: e.Name, Size: e.Size, Mode: 0o600,
		ModTime: created, Format: tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("archive: write header %s: %w", m.Name, err)
	}
	h := sha256.New()
	// Read one byte past the expected size so growth is detected.
	n, err := io.Copy(h, io.LimitReader(io.TeeReader(rc, tw), e.Size+1))
	if err != nil {
		if errors.Is(err, tar.ErrWriteTooLong) {
			return corrupt("member %s changed while writing", m.Name)
		}
		return fmt.Errorf("archive: write %s: %w", m.Name, err)
	}
	if n != e.Size || hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		return corrupt("member %s changed while writing", m.Name)
	}
	return nil
}

// Write writes a tar archive to w: the manifest first, then every member in
// order. It fills m.FormatVersion and m.Members and returns the final manifest.
func Write(w io.Writer, m Manifest, members []Member) (*Manifest, error) {
	m.FormatVersion = FormatVersion
	m.Members = make([]Entry, 0, len(members))
	seen := map[string]bool{}
	for _, mem := range members {
		if !validName(mem.Name) || seen[mem.Name] {
			return nil, fmt.Errorf("archive: invalid or duplicate member name %q", mem.Name)
		}
		seen[mem.Name] = true
		e, err := hashMember(mem)
		if err != nil {
			return nil, err
		}
		m.Members = append(m.Members, e)
	}
	mj, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("archive: marshal manifest: %w", err)
	}
	tw := tar.NewWriter(w)
	hdr := &tar.Header{
		Typeflag: tar.TypeReg, Name: ManifestName, Size: int64(len(mj)), Mode: 0o600,
		ModTime: m.CreatedAt, Format: tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return nil, fmt.Errorf("archive: write manifest: %w", err)
	}
	if _, err := tw.Write(mj); err != nil {
		return nil, fmt.Errorf("archive: write manifest: %w", err)
	}
	for i, mem := range members {
		if err := streamMember(tw, mem, m.Members[i], m.CreatedAt); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("archive: close: %w", err)
	}
	return &m, nil
}

// Extracted is the result of Extract.
type Extracted struct {
	Manifest Manifest
	Files    map[string]string // member name -> temp file path
}

// Remove deletes the temp files still present; missing ones are ignored.
func (x *Extracted) Remove() {
	for _, p := range x.Files {
		_ = os.Remove(p)
	}
}

// tailReader remembers the last 1024 bytes read so Extract can verify the tar
// end-of-archive marker (two zero blocks) was really present.
type tailReader struct {
	r    io.Reader
	tail []byte
}

func (t *tailReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.tail = append(t.tail, p[:n]...)
		if len(t.tail) > 2048 {
			t.tail = append([]byte(nil), t.tail[len(t.tail)-1024:]...)
		}
	}
	return n, err
}

func (t *tailReader) endsWithZeroBlocks() bool {
	if len(t.tail) < 1024 {
		return false
	}
	return !bytes.ContainsFunc(t.tail[len(t.tail)-1024:], func(r rune) bool { return r != 0 })
}

func wrapTarErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return corrupt("truncated archive")
	}
	return corrupt("%v", err)
}

func readManifest(tr *tar.Reader) (Manifest, error) {
	var m Manifest
	hdr, err := tr.Next()
	if err != nil {
		return m, wrapTarErr(err)
	}
	if hdr.Name != ManifestName || hdr.Typeflag != tar.TypeReg {
		return m, corrupt("first member is %q, want %s", hdr.Name, ManifestName)
	}
	if hdr.Size > MaxManifestBytes {
		return m, corrupt("manifest larger than %d bytes", MaxManifestBytes)
	}
	b, err := io.ReadAll(io.LimitReader(tr, MaxManifestBytes+1))
	if err != nil {
		return m, wrapTarErr(err)
	}
	if len(b) > MaxManifestBytes {
		return m, corrupt("manifest larger than %d bytes", MaxManifestBytes)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, corrupt("manifest: %v", err)
	}
	if m.FormatVersion > FormatVersion {
		return m, fmt.Errorf("%w: format_version %d", ErrFormatTooNew, m.FormatVersion)
	}
	if m.FormatVersion < 1 {
		return m, corrupt("format_version %d", m.FormatVersion)
	}
	names := map[string]bool{}
	for _, e := range m.Members {
		if !validName(e.Name) || names[e.Name] {
			return m, corrupt("manifest member name %q invalid or duplicated", e.Name)
		}
		names[e.Name] = true
		if e.Size < 0 || e.Size > MaxMemberBytes {
			return m, corrupt("manifest size for %s out of range", e.Name)
		}
		if raw, err := hex.DecodeString(e.SHA256); err != nil || len(raw) != sha256.Size || e.SHA256 != strings.ToLower(e.SHA256) {
			return m, corrupt("manifest sha256 for %s malformed", e.Name)
		}
	}
	return m, nil
}

// Extract reads an archive, verifying the manifest and every member's size and
// SHA-256. Members named in keep are written to temp files in dir (mode 0600);
// the rest are verified and discarded. On any error all temp files are removed.
func Extract(r io.Reader, dir string, keep ...string) (x *Extracted, err error) {
	files := map[string]string{}
	defer func() {
		if err != nil {
			for _, p := range files {
				_ = os.Remove(p)
			}
			x = nil
		}
	}()
	tail := &tailReader{r: r}
	tr := tar.NewReader(tail)
	m, err := readManifest(tr)
	if err != nil {
		return nil, err
	}
	listed := make(map[string]Entry, len(m.Members))
	for _, e := range m.Members {
		listed[e.Name] = e
	}
	wantKeep := map[string]bool{}
	for _, k := range keep {
		wantKeep[k] = true
	}
	seen := map[string]bool{}
	for {
		hdr, nerr := tr.Next()
		if errors.Is(nerr, io.EOF) {
			break
		}
		if nerr != nil {
			return nil, wrapTarErr(nerr)
		}
		if err := extractOne(tr, hdr, listed, seen, wantKeep, dir, files); err != nil {
			return nil, err
		}
	}
	if !tail.endsWithZeroBlocks() {
		return nil, corrupt("truncated archive (no end marker)")
	}
	for _, e := range m.Members {
		if !seen[e.Name] {
			return nil, corrupt("member %s missing", e.Name)
		}
	}
	return &Extracted{Manifest: m, Files: files}, nil
}

func extractOne(tr *tar.Reader, hdr *tar.Header, listed map[string]Entry, seen, wantKeep map[string]bool, dir string, files map[string]string) (err error) {
	if hdr.Typeflag != tar.TypeReg {
		return corrupt("member %q is not a regular file", hdr.Name)
	}
	if !validName(hdr.Name) {
		return corrupt("member name %q not allowed", hdr.Name)
	}
	e, ok := listed[hdr.Name]
	if !ok {
		return corrupt("member %q not in manifest", hdr.Name)
	}
	if seen[hdr.Name] {
		return corrupt("duplicate member %q", hdr.Name)
	}
	seen[hdr.Name] = true
	if hdr.Size != e.Size || hdr.Size > MaxMemberBytes {
		return corrupt("member %s size %d, manifest says %d", hdr.Name, hdr.Size, e.Size)
	}
	h := sha256.New()
	var dst io.Writer = h
	var tmp *os.File
	if wantKeep[hdr.Name] {
		f, cerr := os.CreateTemp(dir, ".restore-*")
		if cerr != nil {
			return fmt.Errorf("archive: temp file: %w", cerr)
		}
		files[hdr.Name] = f.Name()
		tmp = f
		defer func() {
			if cerr := f.Close(); err == nil && cerr != nil {
				err = fmt.Errorf("archive: close temp file: %w", cerr)
			}
		}()
		dst = io.MultiWriter(f, h)
	}
	n, cerr := io.Copy(dst, tr)
	if cerr != nil {
		if errors.Is(cerr, io.ErrUnexpectedEOF) || errors.Is(cerr, io.EOF) {
			return wrapTarErr(cerr)
		}
		return fmt.Errorf("archive: read %s: %w", hdr.Name, cerr)
	}
	if n != e.Size || hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		return corrupt("member %s does not match its manifest entry", hdr.Name)
	}
	if tmp != nil {
		if serr := tmp.Sync(); serr != nil {
			return fmt.Errorf("archive: sync temp file: %w", serr)
		}
	}
	return nil
}

package archive

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var created = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

func memBytes(name string, b []byte) Member {
	return Member{Name: name, Open: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	}}
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func baseManifest() Manifest {
	return Manifest{CreatedAt: created, RulewardenVersion: "test", SchemaVersion: 3}
}

// rawTar builds a tar from (name, typeflag, body) triples with no validation.
type rawEntry struct {
	name string
	typ  byte
	body []byte
	link string
}

func rawTar(t *testing.T, entries []rawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o600, Size: int64(len(e.body)), Linkname: e.link}
		if e.typ != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func manifestJSON(t *testing.T, m Manifest) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func entryFor(name string, b []byte) Entry {
	return Entry{Name: name, Size: int64(len(b)), SHA256: sum(b)}
}

func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("dir not empty: %v", ents)
	}
}

func TestWriteExtractRoundTrip(t *testing.T) {
	db := []byte("sqlite bytes")
	rules := []byte("*filter\nCOMMIT\n")
	var buf bytes.Buffer
	got, err := Write(&buf, baseManifest(), []Member{
		memBytes(MemberDB, db), memBytes(MemberLastConfirmed, rules), memBytes(MemberOutcomes, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.FormatVersion != 1 || len(got.Members) != 3 {
		t.Fatalf("manifest: %+v", got)
	}
	want := []Entry{entryFor(MemberDB, db), entryFor(MemberLastConfirmed, rules), entryFor(MemberOutcomes, nil)}
	if !reflect.DeepEqual(got.Members, want) {
		t.Fatalf("members = %+v want %+v", got.Members, want)
	}
	dir := t.TempDir()
	x, err := Extract(&buf, dir, MemberDB)
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Files) != 1 {
		t.Fatalf("files = %v", x.Files)
	}
	b, err := os.ReadFile(x.Files[MemberDB])
	if err != nil || !bytes.Equal(b, db) {
		t.Fatalf("content %q err %v", b, err)
	}
	if filepath.Dir(x.Files[MemberDB]) != dir {
		t.Fatalf("temp file not in dir: %s", x.Files[MemberDB])
	}
	if !reflect.DeepEqual(x.Manifest, *got) {
		t.Fatalf("manifest = %+v want %+v", x.Manifest, *got)
	}
	st, _ := os.Stat(x.Files[MemberDB])
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	x.Remove()
	assertEmpty(t, dir)
}

func TestManifestIsFirstMember(t *testing.T) {
	var buf bytes.Buffer
	if _, err := Write(&buf, baseManifest(), []Member{memBytes(MemberDB, []byte("x"))}); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&buf)
	hdr, err := tr.Next()
	if err != nil || hdr.Name != ManifestName {
		t.Fatalf("first = %+v err %v", hdr, err)
	}
	hdr, err = tr.Next()
	if err != nil || hdr.Name != MemberDB || hdr.Mode != 0o600 || hdr.Uid != 0 || hdr.Gid != 0 || !hdr.ModTime.Equal(created) {
		t.Fatalf("second = %+v err %v", hdr, err)
	}
}

func TestExtractRejects(t *testing.T) {
	good := []byte("good")
	man := func(es ...Entry) []byte {
		return manifestJSON(t, Manifest{FormatVersion: 1, CreatedAt: created, Members: es})
	}
	reg := byte(tar.TypeReg)
	tampered := []byte("gooX")
	big := bytes.Repeat([]byte{' '}, MaxManifestBytes+1)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"tampered byte", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor(MemberDB, good)), ""}, {MemberDB, reg, tampered, ""}}), ErrCorrupt},
		{"missing member", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor(MemberDB, good), entryFor(MemberOutcomes, good)), ""}, {MemberDB, reg, good, ""}}), ErrCorrupt},
		{"unlisted member", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor(MemberDB, good)), ""}, {MemberDB, reg, good, ""}, {MemberOutcomes, reg, good, ""}}), ErrCorrupt},
		{"duplicate member", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor(MemberDB, good)), ""}, {MemberDB, reg, good, ""}, {MemberDB, reg, good, ""}}), ErrCorrupt},
		{"dotdot name", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor("../x", good)), ""}, {"../x", reg, good, ""}}), ErrCorrupt},
		{"absolute name", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor("/x", good)), ""}, {"/x", reg, good, ""}}), ErrCorrupt},
		{"symlink", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor(MemberDB, good)), ""}, {MemberDB, tar.TypeSymlink, nil, "/etc/passwd"}}), ErrCorrupt},
		{"manifest not first", rawTar(t, []rawEntry{{MemberDB, reg, good, ""}, {ManifestName, reg, man(entryFor(MemberDB, good)), ""}}), ErrCorrupt},
		{"manifest too big", rawTar(t, []rawEntry{{ManifestName, reg, big, ""}}), ErrCorrupt},
		{"manifest not json", rawTar(t, []rawEntry{{ManifestName, reg, []byte("nope"), ""}}), ErrCorrupt},
		{"size mismatch", rawTar(t, []rawEntry{{ManifestName, reg, man(Entry{Name: MemberDB, Size: 99, SHA256: sum(good)}), ""}, {MemberDB, reg, good, ""}}), ErrCorrupt},
		{"bad hash text", rawTar(t, []rawEntry{{ManifestName, reg, man(Entry{Name: MemberDB, Size: 4, SHA256: "ABC"}), ""}, {MemberDB, reg, good, ""}}), ErrCorrupt},
		{"duplicate manifest entry", rawTar(t, []rawEntry{{ManifestName, reg, man(entryFor(MemberDB, good), entryFor(MemberDB, good)), ""}, {MemberDB, reg, good, ""}}), ErrCorrupt},
		{"format too new", rawTar(t, []rawEntry{{ManifestName, reg, manifestJSON(t, Manifest{FormatVersion: 2, CreatedAt: created}), ""}}), ErrFormatTooNew},
		{"format zero", rawTar(t, []rawEntry{{ManifestName, reg, manifestJSON(t, Manifest{FormatVersion: 0, CreatedAt: created}), ""}}), ErrCorrupt},
		{"empty archive", nil, ErrCorrupt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			x, err := Extract(bytes.NewReader(tc.data), dir, MemberDB, MemberOutcomes, "/x", "../x")
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v want %v", err, tc.want)
			}
			if x != nil {
				t.Fatalf("got non-nil Extracted on error")
			}
			assertEmpty(t, dir)
		})
	}
}

func TestExtractTruncatedAtEveryBoundary(t *testing.T) {
	var buf bytes.Buffer
	_, err := Write(&buf, baseManifest(), []Member{
		memBytes(MemberDB, bytes.Repeat([]byte("a"), 1500)), memBytes(MemberOutcomes, []byte("{}")),
	})
	if err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()
	cuts := []int{len(full) - 1}
	for n := 0; n < len(full); n += 512 {
		cuts = append(cuts, n)
	}
	for _, n := range cuts {
		dir := t.TempDir()
		x, err := Extract(bytes.NewReader(full[:n]), dir, MemberDB, MemberOutcomes)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("cut at %d of %d: err = %v, want ErrCorrupt", n, len(full), err)
		}
		if x != nil {
			t.Fatalf("cut at %d: non-nil result", n)
		}
		assertEmpty(t, dir)
	}
	// And the untruncated archive is accepted, with trailing junk ignored.
	dir := t.TempDir()
	x, err := Extract(bytes.NewReader(append(append([]byte{}, full...), "trailing junk"...)), dir, MemberDB)
	if err != nil {
		t.Fatalf("full archive: %v", err)
	}
	x.Remove()
}

func TestWriteDetectsChangedMember(t *testing.T) {
	calls := 0
	m := Member{Name: MemberDB, Open: func() (io.ReadCloser, error) {
		calls++
		if calls == 1 {
			return io.NopCloser(strings.NewReader("aaaa")), nil
		}
		return io.NopCloser(strings.NewReader("bbbb")), nil
	}}
	_, err := Write(io.Discard, baseManifest(), []Member{m})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
	for _, second := range []string{"aaa", "aaaaa"} {
		calls = 0
		s := second
		m := Member{Name: MemberDB, Open: func() (io.ReadCloser, error) {
			calls++
			if calls == 1 {
				return io.NopCloser(strings.NewReader("aaaa")), nil
			}
			return io.NopCloser(strings.NewReader(s)), nil
		}}
		if _, err := Write(io.Discard, baseManifest(), []Member{m}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("second %q: err = %v", s, err)
		}
	}
}

func TestWriteRejectsBadMembers(t *testing.T) {
	for _, names := range [][]string{{"../x"}, {"/x"}, {""}, {ManifestName}, {MemberDB, MemberDB}} {
		var ms []Member
		for _, n := range names {
			ms = append(ms, memBytes(n, []byte("x")))
		}
		if _, err := Write(io.Discard, baseManifest(), ms); err == nil {
			t.Fatalf("names %v accepted", names)
		}
	}
	failOpen := Member{Name: MemberDB, Open: func() (io.ReadCloser, error) { return nil, errors.New("boom") }}
	if _, err := Write(io.Discard, baseManifest(), []Member{failOpen}); err == nil {
		t.Fatal("open error swallowed")
	}
}

// repeatReader yields an endless repeating pattern.
type repeatReader struct{ pos int }

var pattern = []byte("0123456789abcdef-rulewarden-backup-stream-")

func (r *repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = pattern[(r.pos+i)%len(pattern)]
	}
	r.pos += len(p)
	return len(p), nil
}

func TestWriteExtractLargeMemberStreams(t *testing.T) {
	const size = 64 << 20
	open := func() (io.ReadCloser, error) {
		return io.NopCloser(io.LimitReader(&repeatReader{}, size)), nil
	}
	want := sha256.New()
	if _, err := io.Copy(want, io.LimitReader(&repeatReader{}, size)); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	var m *Manifest
	var werr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		m, werr = Write(pw, baseManifest(), []Member{{Name: MemberDB, Open: open}})
		_ = pw.CloseWithError(werr)
	}()
	dir := t.TempDir()
	x, err := Extract(pr, dir, MemberDB)
	if err != nil {
		_ = pr.CloseWithError(err) // unblock the writer goroutine
	}
	<-done
	if werr != nil || err != nil {
		t.Fatalf("write %v extract %v", werr, err)
	}
	if m.Members[0].Size != size || m.Members[0].SHA256 != hex.EncodeToString(want.Sum(nil)) {
		t.Fatalf("entry %+v", m.Members[0])
	}
	f, err := os.Open(x.Files[MemberDB])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got := sha256.New()
	if _, err := io.Copy(got, f); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatal("extracted hash differs")
	}
	x.Remove()
}

func TestRemoveIgnoresRenamed(t *testing.T) {
	var buf bytes.Buffer
	if _, err := Write(&buf, baseManifest(), []Member{
		memBytes(MemberDB, []byte("a")), memBytes(MemberOutcomes, []byte("b")), memBytes(MemberLastConfirmed, []byte("c")),
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	x, err := Extract(&buf, dir, MemberDB, MemberOutcomes, MemberLastConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(x.Files[MemberDB], moved); err != nil {
		t.Fatal(err)
	}
	x.Remove()
	assertEmpty(t, dir)
	if _, err := os.Stat(moved); err != nil {
		t.Fatalf("renamed file touched: %v", err)
	}
}

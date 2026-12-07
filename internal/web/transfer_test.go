package web

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func (h *harness) download(path string, want int) (string, http.Header) {
	h.t.Helper()
	resp, err := h.c.Get(h.ts.URL + path)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		h.t.Fatalf("GET %s: %d, want %d\n%s", path, resp.StatusCode, want, excerpt(string(b)))
	}
	return string(b), resp.Header
}

func TestExports(t *testing.T) {
	h := newHarness(t)
	h.setup()
	if body := h.get("/transfer", http.StatusOK); !strings.Contains(body, "Import into your draft") || !strings.Contains(body, "persistable part") {
		t.Fatalf("transfer page\n%s", excerpt(body))
	}

	full, hdr := h.download("/transfer/export", http.StatusOK)
	if !strings.HasPrefix(full, "# Live ruleset, exported by rulewarden") || !strings.Contains(full, "-A DOCKER ") ||
		!strings.Contains(hdr.Get("Content-Disposition"), `filename="rulewarden-live-`) || strings.Contains(full, "[10:1000]") {
		t.Fatalf("full export %v\n%s", hdr, full)
	}
	p, hdr := h.download("/transfer/export?what=live&part=persistable", http.StatusOK)
	if strings.Contains(p, "DOCKER") || !strings.Contains(p, "-A RW-INPUT -s 203.0.113.0/24 -j DROP") ||
		!strings.Contains(hdr.Get("Content-Disposition"), "-persistable-") || !strings.Contains(p, "persistable part only") {
		t.Fatalf("persistable export\n%s", p)
	}

	// The draft export shows the draft's changes.
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	if d, _ := h.download("/transfer/export?what=draft", http.StatusOK); !strings.Contains(d, "--dport 443") || !strings.HasPrefix(d, "# Draft") {
		t.Fatalf("draft export\n%s", d)
	}
	h.download("/transfer/export?what=nope", http.StatusNotFound)

	// History exports.
	v1, _ := h.download("/history/1/export", http.StatusOK)
	if !strings.Contains(v1, "Version v1 (bootstrap") || !strings.Contains(v1, "-A DOCKER ") {
		t.Fatalf("v1 export\n%s", v1)
	}
	if v1p, _ := h.download("/history/1/export?part=persistable", http.StatusOK); strings.Contains(v1p, "DOCKER") {
		t.Fatalf("v1 persistable export\n%s", v1p)
	}
	h.download("/history/999/export", http.StatusNotFound)
	h.download("/history/x/export", http.StatusNotFound)
	if n := h.auditCount(audit.RulesetExported); n != 5 {
		t.Fatalf("%d export audit events", n)
	}
}

const importFile = "*filter\n:RW-INPUT - [0:0]\n:RW-WEB - [0:0]\n-A RW-INPUT -s 203.0.113.0/24 -j DROP\n-A RW-INPUT -j RW-WEB\n-A RW-WEB -p tcp -m tcp --dport 443 -j ACCEPT\nCOMMIT\n"

func TestImportPreviewAddApply(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()

	body := h.post("/transfer/import", url.Values{"text": {otherHost}}, http.StatusOK)
	for _, s := range []string{"Preview", "owned by docker (locked)", "security", "Add to my draft", "filter/RW-WEB"} {
		if !strings.Contains(body, s) {
			t.Fatalf("preview lacks %q\n%s", s, excerpt(body))
		}
	}
	if _, err := h.st.GetDraft(ctx, 1); err == nil {
		t.Fatal("a preview must not touch the draft")
	}

	// Parse errors are shown with the line.
	body = h.post("/transfer/import", url.Values{"text": {"*filter\n-A INPUT --bogus\nCOMMIT\n"}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, "can&#39;t be imported") || !strings.Contains(body, "line 2") {
		t.Fatalf("parse error\n%s", excerpt(body))
	}

	// Upload as a file, confirm, and it lands in the draft.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "rules.v4")
	_, _ = fw.Write([]byte(importFile))
	_ = mw.WriteField("confirm", "1")
	_ = mw.Close()
	resp, err := h.c.Post(h.ts.URL+"/transfer/import", mw.FormDataContentType(), &buf)
	body = h.check(resp, err, http.StatusOK)
	if !strings.Contains(body, "Imported into your draft: 2 chain(s) changed") {
		t.Fatalf("import\n%s", excerpt(body))
	}
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil || len(d.ChangeSet.Changes) != 2 {
		t.Fatalf("draft %+v, %v", d.ChangeSet, err)
	}
	if n := h.auditCount(audit.DraftImported); n != 1 {
		t.Fatalf("%d import audit events", n)
	}

	// The same file again: nothing to do.
	if body := h.post("/transfer/import", url.Values{"text": {importFile}, "confirm": {"1"}}, http.StatusOK); !strings.Contains(body, "Nothing to import") {
		t.Fatalf("re-import\n%s", excerpt(body))
	}

	// Applying the draft records an import version.
	h.post("/draft/apply", url.Values{"comment": {"from staging"}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending := h.exec.pending
	h.exec.mu.Unlock()
	if pending == nil {
		t.Fatal("not applied")
	}
	h.post("/apply/confirm", url.Values{"apply_id": {pending.ApplyID}}, http.StatusOK)
	v, err := h.st.LatestVersion(ctx)
	if err != nil || v.Kind != store.KindImport {
		t.Fatalf("version %+v, %v", v, err)
	}
	var marker bool
	if err := h.st.GetSetting(ctx, importKey(1), &marker); err == nil {
		t.Fatal("the import marker must be cleared after confirm")
	}

	// A plain edit afterwards is an apply again.
	h.post("/ruleset/filter/RW-WEB/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"80"}, "target": {"ACCEPT"}}, http.StatusOK)
	dr := h.srv.draftKind(httptestRequest(), draftReview{Draft: store.Draft{UserID: 1}})
	if dr != store.KindApply {
		t.Fatalf("kind %s", dr)
	}
}

func httptestRequest() *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	return r
}

func TestImportReplaceAndDraftHandling(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	file := "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n"
	body := h.post("/transfer/import", url.Values{"text": {file}, "replace": {"1"}}, http.StatusOK)
	if !strings.Contains(body, "never deleted by an import") || !strings.Contains(body, `name="replace" value="1"`) {
		t.Fatalf("replace preview\n%s", excerpt(body))
	}
	h.post("/transfer/import", url.Values{"text": {file}, "replace": {"1"}, "confirm": {"1"}}, http.StatusOK)
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil || findChange(&d.ChangeSet, "filter", "RW-INPUT") < 0 {
		t.Fatalf("RW-INPUT should be deleted in the draft: %+v %v", d.ChangeSet, err)
	}

	// Discarding clears the import marker.
	h.post("/draft/discard", url.Values{}, http.StatusOK)
	var marker bool
	if err := h.st.GetSetting(ctx, importKey(1), &marker); err == nil {
		t.Fatal("marker kept after discard")
	}

	// A draft that is out of date is refused.
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.mutate(func(s string) string {
		return strings.Replace(s, "-A RW-INPUT -s 203.0.113.0/24 -j DROP\n", "-A RW-INPUT -s 203.0.113.0/24 -j DROP\n-A RW-INPUT -s 192.0.2.1/32 -j DROP\n", 1)
	})
	body = h.post("/transfer/import", url.Values{"text": {importFile}}, http.StatusConflict)
	if !strings.Contains(body, "out of date") {
		t.Fatalf("conflict\n%s", excerpt(body))
	}
}

package web

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Import and export (spec §2 /transfer, scope doc "Import and export").

func importKey(uid int64) string { return "draft.import." + strconv.FormatInt(uid, 10) }

type transferPage struct {
	HasDraft bool
	Text     string // the file being previewed
	Replace  bool
	Error    string
	Plan     *importPlan
	Issues   []rules.Issue // validation issues of the draft after the import
	Unlocked []string
}

func (s *Server) transferView(w http.ResponseWriter, r *http.Request) {
	p := transferPage{}
	if sess(r).Role.AtLeast("operator") {
		if d, err := s.loadDraft(r.Context(), sess(r).User.ID); err == nil {
			p.HasDraft = len(d.ChangeSet.Changes) > 0
		}
	}
	s.render(w, r, http.StatusOK, "transfer", "Import and export", p)
}

// exportPart renders the requested part of a classified ruleset.
func exportPart(rs *rules.Ruleset, part string) (string, []string) {
	if part == "persistable" {
		p, notes := persist.Persistable(rs)
		return rules.Render(p), notes
	}
	return rules.Render(rs), nil
}

func sendRules(w http.ResponseWriter, name, header, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, header+body)
}

func exportHeader(what string, notes []string) string {
	h := "# " + what + ", exported by rulewarden at " + time.Now().UTC().Format(time.RFC3339) + "\n"
	for _, n := range notes {
		h += "# Left out: " + n + "\n"
	}
	return h
}

func exportName(what, part string) string {
	n := "rulewarden-" + what
	if part == "persistable" {
		n += "-persistable"
	}
	return n + "-" + time.Now().UTC().Format("20060102-150405") + ".rules"
}

// transferExport downloads the live ruleset (full or persistable part) or the user's draft.
func (s *Server) transferExport(w http.ResponseWriter, r *http.Request) {
	part := r.URL.Query().Get("part")
	what := r.URL.Query().Get("what")
	if part != "persistable" {
		part = "full"
	}
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	rs, label := ls.RS, "Live ruleset"
	switch what {
	case "", "live":
		what = "live"
	case "draft":
		sc := sess(r)
		if !sc.Role.AtLeast("operator") {
			s.fail(w, r, http.StatusForbidden, "Only operators and admins have a draft.")
			return
		}
		d, err := s.loadDraft(r.Context(), sc.User.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		drs, issues := s.classifyDraft(ls, d.ChangeSet)
		if drs == nil {
			s.fail(w, r, http.StatusConflict, "Your draft no longer fits the live ruleset ("+strconv.Itoa(len(issues))+" problem(s)). Open the draft to rebase it.")
			return
		}
		rs, label = drs, "Draft (live ruleset with your changes)"
	default:
		s.fail(w, r, http.StatusNotFound, "Unknown export.")
		return
	}
	body, notes := exportPart(rs, part)
	if part == "persistable" {
		label += ", persistable part only (no tool-owned rules)"
	}
	s.audit(r, audit.RulesetExported, what, map[string]any{"part": part})
	sendRules(w, exportName(what, part), exportHeader(label, notes), body)
}

// historyExport downloads a version's recorded snapshot.
func (s *Server) historyExport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such version.")
		return
	}
	v, err := s.Store.GetVersion(r.Context(), id)
	if err != nil || v.SnapshotText == "" {
		s.fail(w, r, http.StatusNotFound, "This version has no recorded ruleset.")
		return
	}
	part := r.URL.Query().Get("part")
	if part != "persistable" {
		part = "full"
	}
	rs, err := rules.ParseLive(v.SnapshotText)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	label := "Version v" + strconv.FormatInt(id, 10) + " (" + string(v.Kind) + ", " + v.CreatedAt.UTC().Format(time.RFC3339) + ")"
	var body string
	var notes []string
	if part == "persistable" {
		ctx := r.Context()
		st, _ := s.Exec.Status(ctx) // the classifier's extra prefixes; nil is fine
		s.classifier(st).Classify(rs)
		body, notes = exportPart(rs, part)
		label += ", persistable part only (no tool-owned rules)"
	} else {
		body = v.SnapshotText
	}
	s.audit(r, audit.RulesetExported, "v"+strconv.FormatInt(id, 10), map[string]any{"part": part})
	sendRules(w, exportName("v"+strconv.FormatInt(id, 10), part), exportHeader(label, notes), body)
}

// importText reads the uploaded file, or the pasted text if no file was chosen.
func importText(r *http.Request) (string, error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(rules.MaxInputBytes); err != nil {
			return "", err
		}
		if f, _, err := r.FormFile("file"); err == nil {
			defer f.Close()
			b, err := io.ReadAll(io.LimitReader(f, rules.MaxInputBytes+1))
			if err != nil {
				return "", err
			}
			if len(b) > 0 {
				return string(b), nil
			}
		}
	}
	return strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n"), nil
}

// transferImport previews an import (step 1) or adds it to the draft (step 2, confirm=1).
func (s *Server) transferImport(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	text, err := importText(r)
	p := transferPage{Text: text}
	show := func(status int) { s.render(w, r, status, "transfer", "Import and export", p) }
	if err != nil {
		var mbe *http.MaxBytesError
		p.Error = "Can't read the upload: " + err.Error()
		if errors.As(err, &mbe) {
			p.Error = "The upload is too large. The limit is 1 MiB."
		}
		p.Text = ""
		show(http.StatusRequestEntityTooLarge)
		return
	}
	p.Replace = r.PostFormValue("replace") == "1"
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.HasDraft = len(d.ChangeSet.Changes) > 0
	for o := range ls.Unlocked {
		p.Unlocked = append(p.Unlocked, o)
	}
	cl := s.classifier(ls.Status)
	file, err := parseImport(text, cl)
	if err != nil {
		p.Error = "The file can't be imported: " + err.Error()
		show(http.StatusUnprocessableEntity)
		return
	}
	plan, err := planImport(ls.RS, d.ChangeSet, file, cl, ls.Unlocked, p.Replace)
	if err != nil {
		p.Error = "Can't import: " + err.Error() + ". Open the draft and rebase or discard it first."
		show(http.StatusConflict)
		return
	}
	p.Plan = &plan
	if _, issues := s.classifyDraft(ls, plan.Changes); len(issues) > 0 {
		p.Issues = issues
	}
	if r.PostFormValue("confirm") != "1" {
		show(http.StatusOK)
		return
	}
	if !plan.Changed() {
		redirectFlash(w, r, "/transfer", "Nothing to import: the draft already matches the file.")
		return
	}
	d.ChangeSet = plan.Changes
	if err := s.saveDraft(r.Context(), d); err != nil {
		s.internal(w, r, err)
		return
	}
	_ = s.Store.DeleteSetting(r.Context(), revertKey(sc.User.ID))
	if err := s.Store.SetSetting(r.Context(), importKey(sc.User.ID), true, sc.User.ID); err != nil {
		s.Log.Warn("import marker", "err", err)
	}
	var chains []string
	for _, it := range plan.Items {
		if it.Action == ImportCreate || it.Action == ImportReplace || it.Action == ImportDelete {
			chains = append(chains, it.Action+" "+it.Table+"/"+it.Chain)
		}
	}
	s.audit(r, audit.DraftImported, "draft", map[string]any{"chains": chains, "replace": p.Replace,
		"skipped": plan.Count(ImportSkipped), "bytes": len(text)})
	redirectFlash(w, r, "/draft", "Imported into your draft: "+strconv.Itoa(len(chains))+" chain(s) changed. Review it and apply as usual.")
}

// draftKind returns the version kind for applying the user's draft.
func (s *Server) draftKind(r *http.Request, dr draftReview) store.VersionKind {
	if dr.RevertOf > 0 {
		return store.KindRevert
	}
	var imported bool
	if err := s.Store.GetSetting(r.Context(), importKey(dr.Draft.UserID), &imported); err == nil && imported {
		return store.KindImport
	}
	return store.KindApply
}

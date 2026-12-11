package web

import (
	"net/http"
	"strings"
	"testing"
)

// Markup that axe checks: aria-label is only allowed on elements with a role.
func TestLockedRowIconHasRole(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := h.get("/ruleset/filter/DOCKER", http.StatusOK)
	if !strings.Contains(body, `<span role="img" aria-label="locked">`) {
		t.Fatalf("locked icon needs role=img\n%s", excerpt(body))
	}
	if strings.Contains(body, `<span aria-label="locked">`) {
		t.Fatal("aria-label on a span without a role")
	}
}

func TestDriftDiffIsAGroup(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(addHandRule)
	h.srv.ScanDrift(t.Context())
	body := h.get("/drift", http.StatusOK)
	if !strings.Contains(body, `<div class="diff" role="group" aria-label="filter/INPUT">`) {
		t.Fatalf("drift diff needs role=group\n%s", excerpt(body))
	}
}

package web

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/owners"
)

const vpnText = `table inet vpnclient {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
	}
	chain output {
		type filter hook output priority filter; policy accept;
	}
}
`

// native sets the fake host's native nftables tables.
func (h *harness) native(tables []owners.NativeTable, text map[string]string) {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	h.exec.native, h.exec.nativeText = tables, text
}

func coexBody(h *harness) string { return html.UnescapeString(h.get("/coexistence", http.StatusOK)) }

func TestCoexDockerIptables(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := coexBody(h)
	for _, want := range []string{
		"Docker owns DOCKER, DOCKER-USER, DOCKER-FORWARD",
		"Docker rebuilds them when containers or the daemon restart, so your edits are temporary",
		"they&#39;re hooked through DOCKER-USER, which Docker evaluates first",
		"🔒 locked",
		`action="/admin/settings/protection"`, `name="owner" value="docker"`, `name="back" value="/coexistence"`,
	} {
		if !strings.Contains(strings.ReplaceAll(body, "&#39;", "'"), strings.ReplaceAll(want, "&#39;", "'")) {
			t.Fatalf("missing %q\n%s", want, excerpt(body))
		}
	}
	// No rulewarden FORWARD hook yet.
	if strings.Contains(body, "FORWARD hook: DOCKER-USER") {
		t.Fatal("hook reported before it exists")
	}
	h.mutate(func(s string) string {
		s = strings.Replace(s, ":RW-INPUT - [0:0]\n", ":RW-INPUT - [0:0]\n:RW-FORWARD - [0:0]\n", 1)
		return strings.Replace(s, "-A DOCKER-USER -j RETURN", "-A DOCKER-USER -j RW-FORWARD\n-A DOCKER-USER -j RETURN", 1)
	})
	if body := coexBody(h); !strings.Contains(body, "FORWARD hook: DOCKER-USER") {
		t.Fatalf("no hook line\n%s", excerpt(body))
	}
	// Unlocked: a Lock button instead.
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/coexistence"}}, http.StatusOK)
	h.post("/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"1"}, "back": {"/coexistence"}}, http.StatusOK)
	if body := coexBody(h); !strings.Contains(body, "🔓 unlocked") || !strings.Contains(body, `name="unlock" value="0"`) {
		t.Fatalf("not unlocked\n%s", excerpt(body))
	}
}

func TestCoexDockerOperatorNoUnlock(t *testing.T) {
	h := newHarness(t)
	h.setup()
	bob := h.operator()
	resp, err := bob.Get(h.ts.URL + "/coexistence")
	body := h.check(resp, err, http.StatusOK)
	if !strings.Contains(body, "Docker owns DOCKER") || strings.Contains(body, `action="/admin/settings/protection"`) {
		t.Fatalf("operator view wrong\n%s", excerpt(body))
	}
}

func TestCoexDockerNftables(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(func(s string) string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, "DOCKER") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	})
	h.native([]owners.NativeTable{{Family: "ip", Name: "docker", Owner: "docker"}}, map[string]string{"ip docker": "table ip docker {\n}\n"})
	body := coexBody(h)
	for _, want := range []string{"native nftables table", "evaluated separately", "can't be edited in v1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q\n%s", want, excerpt(body))
		}
	}
	if strings.Contains(body, "Docker owns DOCKER, DOCKER-USER") || strings.Contains(body, `value="docker"`) {
		t.Fatalf("iptables text shown for the nftables backend\n%s", excerpt(body))
	}
}

func TestCoexNativeSummary(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.native([]owners.NativeTable{{Family: "inet", Name: "vpnclient", Owner: "vpnclient"}}, map[string]string{"inet vpnclient": vpnText})
	body := coexBody(h)
	for _, want := range []string{"inet vpnclient", "input · filter · priority filter · drop", "output · filter · priority filter · accept",
		`href="/ruleset/nft"`, "A packet must be accepted by every base chain on its hook"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q\n%s", want, excerpt(body))
		}
	}
	if !strings.Contains(body, `<li class="base-chain drops">input · filter · priority filter · drop`) {
		t.Fatalf("drop row not flagged\n%s", excerpt(body))
	}
	if strings.Contains(body, `<li class="base-chain drops">output`) {
		t.Fatal("accept row flagged")
	}
}

func TestCoexUfwFirewalldCards(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := coexBody(h)
	for _, want := range []string{"ufw: not seen", "any <code>ufw-*</code> or <code>ufw6-*</code> chain",
		"firewalld: not seen", "native table <code>inet firewalld</code>", "_(direct|ZONES|ZONES_SOURCE)"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q\n%s", want, excerpt(body))
		}
	}
	if strings.Contains(body, `action="/coexistence/ack"`) {
		t.Fatal("ack form without a tool")
	}
	h.mutate(addUfw)
	body = coexBody(h)
	if !strings.Contains(body, "ufw: active") || !strings.Contains(body, "not acknowledged") ||
		!strings.Contains(body, `name="tool" value="ufw"`) || !strings.Contains(body, "firewalld: not seen") {
		t.Fatalf("active ufw card wrong\n%s", excerpt(body))
	}
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/coexistence"}}, http.StatusOK)
	h.post("/coexistence/ack", url.Values{"tool": {"ufw"}}, http.StatusOK)
	body = coexBody(h)
	if !strings.Contains(body, "acknowledged by alice") || strings.Contains(body, `name="tool" value="ufw"`) {
		t.Fatalf("acked card wrong\n%s", excerpt(body))
	}
}

func TestCoexPrefixes(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.exec.mu.Lock()
	h.exec.extra = []owners.Prefix{{Prefix: "MYAGENT-", Owner: "myagent"}}
	h.exec.mu.Unlock()
	body := coexBody(h)
	i, j := strings.Index(body, "MYAGENT-"), strings.Index(body, "f2b-")
	if i < 0 || j < 0 || i > j || !strings.Contains(body, "myagent") || !strings.Contains(body, "RULEWARDEN_EXTRA_TOOL_PREFIXES") {
		t.Fatalf("prefix list wrong (%d, %d)\n%s", i, j, excerpt(body))
	}
}

func TestProtectionBackRedirect(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/coexistence"}}, http.StatusOK)
	cases := []struct{ back string }{{"/coexistence"}, {"https://example.com/"}, {"/coexistence/"}, {"//example.com"}, {""}}
	for _, c := range cases {
		// A client that doesn't follow redirects shows where the POST sends the browser.
		nc := *h.c
		nc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		r2, err := nc.PostForm(h.ts.URL+"/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"0"}, "back": {c.back}})
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		want := "/admin/settings"
		if c.back == "/coexistence" {
			want = "/coexistence"
		}
		if loc := r2.Header.Get("Location"); loc != want {
			t.Errorf("back=%q: Location %q, want %q", c.back, loc, want)
		}
	}
}

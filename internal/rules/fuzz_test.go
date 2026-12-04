package rules

import (
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	f.Add(readFixture(f))
	f.Add(baseText(f))
	f.Add("*filter\n:INPUT DROP [1:2]\n:RW-A - [0:0]\n[5:6] -A INPUT -g RW-A\n-A RW-A -m comment --comment \"a\\\"b\" -j RETURN\nCOMMIT\n")
	f.Add("*nat\n:PREROUTING ACCEPT\n-A PREROUTING -p tcp --dport 80 -j DNAT --to-destination 192.0.2.1:8080\nCOMMIT\n")
	f.Fuzz(func(t *testing.T, text string) {
		rs, err := Parse(text)
		if err != nil {
			return
		}
		_ = ValidateRuleset(rs)
		out := Render(rs)
		if strings.ContainsAny(out, "\r\x00") {
			t.Fatalf("rendered document contains CR or NUL: %q", out)
		}
		for _, tb := range rs.Tables {
			for _, c := range tb.Chains {
				_ = ChainHash(tb.Name, c)
				for _, r := range c.Rules {
					if strings.Contains(RenderRule(r), "\n") {
						t.Fatalf("rendered rule contains a newline: %q", RenderRule(r))
					}
				}
			}
		}
		rs2, err := Parse(out)
		if err != nil {
			t.Fatalf("Render output does not parse: %v\n%s", err, out)
		}
		if out2 := Render(rs2); out2 != out {
			t.Fatalf("Render is not idempotent:\n%s\n---\n%s", out, out2)
		}
	})
}

func FuzzRenderRoundTrip(f *testing.F) {
	for _, tc := range canonCases {
		f.Add(tc.in)
	}
	f.Add(`-m comment --comment "a\"b\\c" -j ACCEPT`)
	f.Add("-m recent --name x --rcheck -j DROP")
	f.Add(`-s ! 192.0.2.1 -p tcp --dport ! 22 -m comment --comment "!" -j RW-A`)
	f.Fuzz(func(t *testing.T, spec string) {
		r, err := ParseRule(spec)
		if err != nil {
			return
		}
		out := RenderRule(r)
		if strings.ContainsAny(out, "\n\r\x00") {
			t.Fatalf("rendered rule contains a line break: %q", out)
		}
		r2, err := ParseRule(out)
		if err != nil {
			t.Fatalf("rendered rule %q does not parse: %v", out, err)
		}
		if out2 := RenderRule(r2); out2 != out {
			t.Fatalf("not a fixed point:\n in: %q\n 1:  %q\n 2:  %q", spec, out, out2)
		}
		if r.Modelled && len(ValidateRule("filter", "RW-X", r)) == 0 {
			if !r2.Modelled {
				t.Fatalf("valid rule %q re-parsed as unmodelled from %q", spec, out)
			}
			if iss := ValidateRule("filter", "RW-X", r2); len(iss) > 0 {
				t.Fatalf("valid rule %q renders as invalid %q: %v", spec, out, iss)
			}
			if strings.Contains(out, `\`) {
				t.Fatalf("validated rule renders an escape: %q", out)
			}
		}
	})
}

// FuzzRenderSafety puts arbitrary strings into every field of a rule: rendering must
// never produce a line break or NUL, and anything containing one (or a double quote)
// must be rejected by validation.
func FuzzRenderSafety(f *testing.F) {
	f.Add("192.0.2.1", "eth0", "comment", "--comment", "x", false)
	f.Add("a\nb", "!", "tcp\r", "--dport", "\"", true)
	f.Add("", "", "", "", "\x00", false)
	f.Fuzz(func(t *testing.T, a, b, c, d, e string, neg bool) {
		r := &Rule{
			Modelled: true,
			Source:   &Value{Value: a},
			InIface:  &Value{Value: b, Negated: neg},
			Protocol: &Value{Value: c},
			Matches: []Match{
				{Module: c, Options: []Option{{Name: d, Negated: neg, Args: []string{a, e}}}},
				{Module: "comment", Options: []Option{{Name: "--comment", Args: []string{e}}}},
			},
			Target: &Target{Name: d, Options: []Option{{Name: "--log-prefix", Args: []string{b}}}},
		}
		out := RenderRule(r)
		if strings.ContainsAny(out, "\n\r\x00") {
			t.Fatalf("rendered rule contains a line break or NUL: %q", out)
		}
		iss := ValidateRule("filter", "INPUT", r)
		if strings.ContainsAny(a+b+c+d+e, "\n\r\x00\"") && len(iss) == 0 {
			t.Fatalf("unsafe input accepted: %q", out)
		}
		un := &Rule{Raw: a + e}
		if strings.ContainsAny(RenderRule(un), "\n\r\x00") {
			t.Fatal("unmodelled rule rendered a line break")
		}
		if strings.ContainsAny(a+e, "\n\r\x00") && len(ValidateRule("filter", "INPUT", un)) == 0 {
			t.Fatal("unsafe raw rule accepted")
		}
		c1 := &Chain{Name: d, Rules: []*Rule{r, un}}
		if strings.ContainsAny(ChainText("filter", c1), "\r\x00") || strings.Count(ChainText("filter", c1), "\n") != 3 {
			t.Fatalf("chain text has wrong line structure: %q", ChainText("filter", c1))
		}
	})
}

package rules

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestTokenize(t *testing.T) {
	cases := []struct {
		in   string
		want []token
	}{
		{"", nil},
		{"  -s  192.0.2.1\t-j ACCEPT ", []token{{"-s", false}, {"192.0.2.1", false}, {"-j", false}, {"ACCEPT", false}}},
		{`--comment "two words"`, []token{{"--comment", false}, {"two words", true}}},
		{`--comment "a\"b\\c"`, []token{{"--comment", false}, {`a"b\c`, true}}},
		{`--comment "y\'z"`, []token{{"--comment", false}, {"y'z", true}}},
		{`--comment ""`, []token{{"--comment", false}, {"", true}}},
		{`ab"c d"e`, []token{{"abc d", true}, {"e", false}}},
		{`"!" !`, []token{{"!", true}, {"!", false}}},
		{`a\b`, []token{{`a\b`, false}}},
	}
	for _, tc := range cases {
		got, err := tokenize(tc.in)
		if err != nil {
			t.Errorf("tokenize(%q): %v", tc.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("tokenize(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{`"abc`, `"abc\"`, `x "`} {
		if _, err := tokenize(bad); !errors.Is(err, errUnterminatedQuote) {
			t.Errorf("tokenize(%q) err = %v", bad, err)
		}
	}
}

func TestParseRuleStructure(t *testing.T) {
	r, err := ParseRule(`! -s 192.0.2.0/24 -d 198.51.100.1 ! -i lo -o eth0 -p tcp ! -f -m conntrack ! --ctstate NEW -m tcp --dport 22 -m comment --comment "two words" -j LOG --log-prefix "x: "`)
	if err != nil {
		t.Fatal(err)
	}
	want := &Rule{
		Source:   &Value{Negated: true, Value: "192.0.2.0/24"},
		Dest:     &Value{Value: "198.51.100.1"},
		InIface:  &Value{Negated: true, Value: "lo"},
		OutIface: &Value{Value: "eth0"},
		Protocol: &Value{Value: "tcp"},
		Fragment: &Value{Negated: true},
		Matches: []Match{
			{Module: "conntrack", Options: []Option{{Name: "--ctstate", Negated: true, Args: []string{"NEW"}}}},
			{Module: "tcp", Options: []Option{{Name: "--dport", Args: []string{"22"}}}},
			{Module: "comment", Options: []Option{{Name: "--comment", Args: []string{"two words"}}}},
		},
		Target:   &Target{Name: "LOG", Options: []Option{{Name: "--log-prefix", Args: []string{"x: "}}}},
		Modelled: true,
		Raw:      r.Raw,
	}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("got %#v", r)
	}
	if r.Comment() != "two words" {
		t.Errorf("Comment() = %q", r.Comment())
	}
}

func TestParseRuleVariants(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		modelled bool
		check    func(t *testing.T, r *Rule)
	}{
		{"goto", "-g RW-A", true, func(t *testing.T, r *Rule) {
			if r.Target == nil || !r.Target.Goto || r.Target.Name != "RW-A" {
				t.Errorf("target %+v", r.Target)
			}
		}},
		{"no target", "-i eth+ -o lo", true, func(t *testing.T, r *Rule) {
			if r.Target != nil {
				t.Error("expected no target")
			}
		}},
		{"empty", "", true, nil},
		{"fragment", "-f -j DROP", true, func(t *testing.T, r *Rule) {
			if r.Fragment == nil || r.Fragment.Negated {
				t.Error("expected -f")
			}
		}},
		{"intrapositioned generic", "-s ! 192.0.2.1 -j DROP", true, func(t *testing.T, r *Rule) {
			if !r.Source.Negated || r.Source.Value != "192.0.2.1" {
				t.Errorf("source %+v", r.Source)
			}
		}},
		{"intrapositioned option", "-p tcp --dport ! 22 -j DROP", true, func(t *testing.T, r *Rule) {
			if o := r.Matches[0].Options[0]; !o.Negated || o.Args[0] != "22" {
				t.Errorf("option %+v", o)
			}
		}},
		{"long generic names", "--source 192.0.2.1 --destination 192.0.2.2 --in-interface lo --protocol udp --jump ACCEPT", true, func(t *testing.T, r *Rule) {
			if r.Source == nil || r.Dest == nil || r.InIface == nil || r.Protocol.Value != "udp" || r.Target.Name != "ACCEPT" {
				t.Errorf("%+v", r)
			}
		}},
		{"aliases", "-p tcp -m tcp --destination-port 22 -m multiport --source-ports 1,2", true, func(t *testing.T, r *Rule) {
			if r.Matches[0].Options[0].Name != "--dport" || r.Matches[1].Options[0].Name != "--sports" {
				t.Errorf("%+v", r.Matches)
			}
		}},
		{"implicit after other match", "-p udp -m comment --comment dns --dport 53 -j ACCEPT", true, func(t *testing.T, r *Rule) {
			if len(r.Matches) != 2 || r.Matches[1].Module != "udp" {
				t.Errorf("%+v", r.Matches)
			}
		}},
		{"implicit joins explicit", "-p tcp -m tcp --sport 1 -m comment --comment x --dport 2", true, func(t *testing.T, r *Rule) {
			if len(r.Matches) != 2 || len(r.Matches[0].Options) != 2 {
				t.Errorf("%+v", r.Matches)
			}
		}},
		{"comment that looks like syntax", "-m comment --comment -j -j ACCEPT", true, func(t *testing.T, r *Rule) {
			if r.Comment() != "-j" || r.Target.Name != "ACCEPT" {
				t.Errorf("%+v", r)
			}
		}},
		{"quoted bang is data", `-m comment --comment "!" -j ACCEPT`, true, func(t *testing.T, r *Rule) {
			if r.Comment() != "!" {
				t.Errorf("comment %q", r.Comment())
			}
		}},
		{"unknown module", "-p tcp -m recent --name foo --rcheck --seconds 60 ! --rttl -j DROP", false, func(t *testing.T, r *Rule) {
			m := r.Matches[0]
			if m.Module != "recent" || len(m.Options) != 4 || m.Options[0].Args[0] != "foo" || !m.Options[3].Negated {
				t.Errorf("%+v", m)
			}
			if r.Target == nil || r.Target.Name != "DROP" {
				t.Errorf("target %+v", r.Target)
			}
		}},
		{"unknown module swallows generic", "-m set --match-set x src -s 192.0.2.1 -j DROP", false, func(t *testing.T, r *Rule) {
			if r.Source != nil {
				t.Error("heuristic mode should not parse generic options")
			}
		}},
		{"unknown option of known module", "-m conntrack --ctexpire 10:20 -j ACCEPT", false, nil},
		{"unknown target with options", "-j TPROXY --on-port 1 --tproxy-mark 0x1", false, func(t *testing.T, r *Rule) {
			if len(r.Target.Options) != 2 {
				t.Errorf("%+v", r.Target)
			}
		}},
		{"foreign target without options", "-j TRACE", false, nil},
		{"jump with options is unknown extension", "-j CHECKSUMX --foo", false, nil},
		{"unknown module bare arg", "-m foo bar ! baz -j DROP", false, func(t *testing.T, r *Rule) {
			o := r.Matches[0].Options[0]
			if o.Name != "" || !o.Negated || len(o.Args) != 2 {
				t.Errorf("%+v", o)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRule(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if r.Modelled != tc.modelled {
				t.Errorf("Modelled = %v", r.Modelled)
			}
			if r.Raw != tc.in {
				t.Errorf("Raw = %q", r.Raw)
			}
			if !r.Modelled && RenderRule(r) != tc.in {
				t.Errorf("unmodelled rule must render Raw, got %q", RenderRule(r))
			}
			if tc.check != nil {
				tc.check(t, r)
			}
		})
	}
}

func TestParseRuleErrors(t *testing.T) {
	cases := map[string]string{
		"! ! -s 192.0.2.1":          `"!" given twice`,
		"-s":                        "-s needs a value",
		"-s 192.0.2.1 -s 192.0.2.2": "-s given twice",
		"! -m tcp":                  "cannot precede -m",
		"-m":                        "-m needs a module name",
		"! -j ACCEPT":               "cannot precede -j",
		"-j":                        "needs a target name",
		"-j ACCEPT -j DROP":         "more than one target",
		"-j ACCEPT !":               "must be followed",
		"--dport 22":                "must follow -m",
		"-p tcp -m tcp --dport":     "needs 1 argument",
		"-p tcp --tcp-flags SYN":    "needs 2 argument",
		"192.0.2.1":                 "unexpected argument",
		"-m comment --comment x y":  "unexpected argument",
		`-m comment --comment "x`:   "unterminated",
		"-m foo":                    "",
		"bar":                       "unexpected argument",
		"a\nb":                      "single line",
		"a\x00":                     "single line",
		"\xff":                      "UTF-8",
	}
	for in, want := range cases {
		_, err := ParseRule(in)
		if want == "" {
			if err != nil {
				t.Errorf("ParseRule(%q): unexpected error %v", in, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseRule(%q) err = %v, want %q", in, err, want)
		}
	}
	if _, err := ParseRule(strings.Repeat("x", MaxInputBytes+1)); err == nil {
		t.Error("expected size error")
	}
	// heuristic mode needs a group to attach to
	p := &ruleParser{r: &Rule{}, heuristic: true}
	if err := p.heuristicToken(token{text: "x"}); err == nil {
		t.Error("expected error")
	}
}

func TestParseDocument(t *testing.T) {
	doc := `# comment
*filter
:INPUT DROP [1:2]
:FORWARD ACCEPT
:OUTPUT ACCEPT [0:0]
:RW-INPUT - [0:0]

[3:4] -A INPUT -j RW-INPUT
--append RW-INPUT -p tcp -m tcp --dport 22 -j ACCEPT
  -A RW-INPUT   -j RETURN
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
COMMIT
`
	rs, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Family != FamilyIPv4 || len(rs.Tables) != 2 {
		t.Fatalf("%+v", rs)
	}
	in := rs.Lookup("filter", "INPUT")
	if !in.Builtin || in.Policy != "DROP" || in.Counters != (Counters{1, 2}) {
		t.Errorf("INPUT = %+v", in)
	}
	if in.Rules[0].Counters != (Counters{3, 4}) {
		t.Errorf("rule counters %+v", in.Rules[0].Counters)
	}
	u := rs.Lookup("filter", "RW-INPUT")
	if u.Builtin || u.Policy != "" || len(u.Rules) != 2 {
		t.Errorf("RW-INPUT = %+v", u)
	}
	if u.Rules[1].Raw != "-j RETURN" {
		t.Errorf("Raw = %q", u.Rules[1].Raw)
	}
	if rs.Lookup("nat", "POSTROUTING") != nil || rs.Lookup("mangle", "INPUT") != nil {
		t.Error("lookup of missing chain should be nil")
	}
	if _, err := Parse(""); err != nil {
		t.Errorf("empty input: %v", err)
	}
}

func TestParseDocumentErrors(t *testing.T) {
	cases := []struct {
		doc  string
		line int
		want string
	}{
		{"*filter\n:INPUT ACCEPT\n", 1, "not terminated by COMMIT"},
		{"COMMIT\n", 1, "COMMIT outside a table"},
		{"*filter\n*nat\n", 2, "before table"},
		{"*bogus\nCOMMIT\n", 1, "unknown table"},
		{"*filter\nCOMMIT\n*filter\nCOMMIT\n", 3, "appears twice"},
		{":INPUT ACCEPT\n", 1, "outside a table"},
		{"*filter\n:INPUT\nCOMMIT\n", 2, "chain declaration must be"},
		{"*filter\n:INPUT ACCEPT\n:INPUT ACCEPT\nCOMMIT\n", 3, "declared twice"},
		{"*filter\n:INPUT -\nCOMMIT\n", 2, "needs a policy"},
		{"*filter\n:FOO ACCEPT\nCOMMIT\n", 2, "cannot have policy"},
		{"*filter\n:INPUT ACCEPT [x:1]\nCOMMIT\n", 2, "counters"},
		{"*filter\n:INPUT ACCEPT [1]\nCOMMIT\n", 2, "counters"},
		{"-A INPUT -j ACCEPT\n", 1, "outside a table"},
		{"*filter\n:INPUT ACCEPT\n[1:2 -A INPUT\nCOMMIT\n", 3, "unterminated counters"},
		{"*filter\n:INPUT ACCEPT\n[a:2] -A INPUT\nCOMMIT\n", 3, "counters"},
		{"*filter\n:INPUT ACCEPT\n-I INPUT -j ACCEPT\nCOMMIT\n", 3, "unsupported command"},
		{"*filter\n:INPUT ACCEPT\n-A\nCOMMIT\n", 3, "needs a chain"},
		{"*filter\n:INPUT ACCEPT\n-A FOO -j ACCEPT\nCOMMIT\n", 3, "not declared"},
		{"*filter\n:INPUT ACCEPT\n-A INPUT -m\nCOMMIT\n", 3, "module name"},
		{"*filter\nfoo\nCOMMIT\n", 2, "unrecognised line"},
		{"*filter\r\nCOMMIT\n", 1, "control character"},
		{"*filter\n\xff\nCOMMIT\n", 2, "UTF-8"},
	}
	for _, tc := range cases {
		_, err := Parse(tc.doc)
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("Parse(%q) err = %v, want ParseError", tc.doc, err)
			continue
		}
		if pe.Line != tc.line || !strings.Contains(pe.Msg, tc.want) {
			t.Errorf("Parse(%q) = line %d %q, want line %d %q", tc.doc, pe.Line, pe.Msg, tc.line, tc.want)
		}
		if !strings.HasPrefix(err.Error(), "line ") {
			t.Errorf("error text %q", err.Error())
		}
	}
}

func TestParseLimits(t *testing.T) {
	_, err := Parse(strings.Repeat("#\n", MaxInputLines+1))
	if err == nil || !strings.Contains(err.Error(), "lines") {
		t.Errorf("line limit: %v", err)
	}
	_, err = Parse(strings.Repeat("#", MaxInputBytes+1))
	if err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("byte limit: %v", err)
	}
	if _, err := Parse(strings.Repeat("#\n", MaxInputLines)); err != nil {
		t.Errorf("at the line limit: %v", err)
	}
	if truncate("abcdef", 3) != "abc..." {
		t.Error("truncate")
	}
}

func TestBuiltinPolicyMustBeAWord(t *testing.T) {
	for _, doc := range []string{
		"*nat\n:PREROUTING ACC\"00\nCOMMIT\n",
		"*filter\n:INPUT accept [0:0]\nCOMMIT\n",
		"*filter\n:INPUT \"ACCEPT\" [0:0]\nCOMMIT\n",
	} {
		if _, err := Parse(doc); err == nil {
			t.Errorf("Parse accepted %q", doc)
		}
	}
}

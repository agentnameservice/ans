package domain

import "testing"

func TestParseSVCBValue(t *testing.T) {
	t.Parallel()
	got, err := ParseSVCBValue("1 . alpn=h2 port=443 no-default-alpn")
	if err != nil {
		t.Fatal(err)
	}
	if got.Priority != 1 || got.Target != "." {
		t.Errorf("priority/target: got %d %q", got.Priority, got.Target)
	}
	want := map[string]string{"alpn": "h2", "port": "443", "no-default-alpn": ""}
	if len(got.Params) != len(want) {
		t.Fatalf("params: got %v", got.Params)
	}
	for k, v := range want {
		if got.Params[k] != v {
			t.Errorf("param %s: got %q want %q", k, got.Params[k], v)
		}
	}

	for _, bad := range []string{"", "1", "x . alpn=h2"} {
		if _, err := ParseSVCBValue(bad); err == nil {
			t.Errorf("ParseSVCBValue(%q): want error", bad)
		}
	}
}

func TestSVCBValueSatisfiedBy(t *testing.T) {
	t.Parallel()
	const owner = "agent.example.com"
	parse := func(s string) SVCBValue {
		t.Helper()
		v, err := ParseSVCBValue(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	tests := []struct {
		name             string
		expected, actual string
		want             bool
	}{
		{"identical", "1 . alpn=h2 port=443", "1 . alpn=h2 port=443", true},
		{"extra params tolerated", "1 . alpn=h2 port=443", "1 . alpn=h2 port=443 key65400=https://agent.example.com/cap", true},
		{"missing expected param", "1 . alpn=h2 port=443 key65400=https://agent.example.com/cap", "1 . alpn=h2 port=443", false},
		{"param value differs", "1 . port=443", "1 . port=8443", false},
		{"priority differs", "1 . port=443", "2 . port=443", false},
		{"dot equals owner in ServiceMode", "1 . port=443", "1 Agent.Example.com. port=443", true},
		{"different target", "1 . port=443", "1 other.example.com. port=443", false},
		{"AliasMode dot is not the owner", "0 .", "0 agent.example.com.", false},
		{"alpn list superset", "1 . alpn=h2", "1 . alpn=h3,h2", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := parse(tc.expected).SatisfiedBy(parse(tc.actual), owner); got != tc.want {
				t.Errorf("%q satisfied by %q: got %v want %v", tc.expected, tc.actual, got, tc.want)
			}
		})
	}
}

// TestSVCParamMatches covers the per-key comparison rule directly,
// including the escaped-comma alpn form.
func TestSVCParamMatches(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		key        string
		want, got  string
		shouldPass bool
	}{
		{"scalar_param_equal", "port", "443", "443", true},
		{"scalar_param_differs", "port", "443", "8443", false},
		{"alpn_single_in_list", "alpn", "h2", "h3,h2", true},
		{"alpn_list_in_longer_list", "alpn", "h2,h3", "h3,h2,http/1.1", true},
		{"alpn_absent_from_list", "alpn", "h2", "h3,http/1.1", false},
		{"alpn_exact", "alpn", "h2", "h2", true},
		// A protocol id may itself contain a comma. These two carry the
		// single-escaped form a person might write by hand; the form that
		// arrives from the wire is pinned in the DNS adapter's
		// TestSplitAlpnAgainstEmittedForm.
		{"alpn_escaped_comma_is_one_id", "alpn", `f\,oo`, `h2,f\,oo`, true},
		{"alpn_escaped_comma_not_two_ids", "alpn", "oo", `h2,f\,oo`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := svcParamMatches(tc.key, tc.want, tc.got); got != tc.shouldPass {
				t.Errorf("svcParamMatches(%q, %q, %q) = %v, want %v",
					tc.key, tc.want, tc.got, got, tc.shouldPass)
			}
		})
	}
}

func TestSplitAlpn(t *testing.T) {
	t.Parallel()
	ids := splitAlpn(`f\\\044oo,h2`)
	if len(ids) != 2 || ids[0] != `f\\\044oo` || ids[1] != "h2" {
		t.Errorf("escaped id must stay one verbatim segment; got %q", ids)
	}
	if ids := splitAlpn(`h2\`); len(ids) != 1 || ids[0] != `h2\` {
		t.Errorf("a trailing lone backslash is kept; got %q", ids)
	}
}

func TestCanonicalDNSName(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"Agent.Example.COM":   "agent.example.com.",
		"agent.example.com.":  "agent.example.com.",
		`agent.example.com\.`: `agent.example.com\..`,
		`a\\.`:                `a\\.`,
		`\\.`:                 `\\.`,
		"":                    ".",
	}
	for in, want := range tests {
		if got := canonicalDNSName(in); got != want {
			t.Errorf("canonicalDNSName(%q) = %q, want %q", in, got, want)
		}
	}
}

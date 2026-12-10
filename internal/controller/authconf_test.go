package controller

import (
	"testing"
)

func TestQuoteConfValue(t *testing.T) {
	for in, want := range map[string]string{
		"hunter2":        `"hunter2"`,
		`a"b`:            `"a\"b"`,
		`a\b`:            `"a\\b"`,
		"a b":            `"a b"`,
		"line\nbreak":    `"line\x0abreak"`,
		"caf\xc3\xa9":    `"caf\xc3\xa9"`,
		"-Abc0123456789": `"-Abc0123456789"`,
	} {
		if got := quoteConfValue(in); got != want {
			t.Errorf("quoteConfValue(%q) = %s, want %s", in, got, want)
		}
	}
	if got, want := renderAuthConf(`p"w`), "requirepass \"p\\\"w\"\nprimaryauth \"p\\\"w\"\n"; got != want {
		t.Errorf("renderAuthConf = %q, want %q", got, want)
	}
}

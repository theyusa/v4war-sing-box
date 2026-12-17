package byedpi

import (
	"reflect"
	"testing"
)

func TestParseArgsPreservesGroupsAndQuotes(t *testing.T) {
	want := []string{"--auto", "t,r", "--split", "1+s", "--fake-sni", "example.test", "--auto", "s,n"}
	got, err := ParseArgs(`--auto "t,r" --split 1+s --fake-sni example.test --auto s,n`)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseArgs() = %#v, want %#v", got, want)
	}
}

func TestParseArgsRejectsInvalidAndListenerOptions(t *testing.T) {
	for _, input := range []string{"--not-real 1", "-p 1080", "--ip=127.0.0.1", "--split", `--fake "unterminated`} {
		if _, err := ParseArgs(input); err == nil {
			t.Errorf("ParseArgs(%q) expected an error", input)
		}
	}
}

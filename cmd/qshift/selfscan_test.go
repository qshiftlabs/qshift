package main

import (
	"bytes"
	"strings"
	"testing"
)

// our own repository must keep its A+: a new deliberate use of weak or classic crypto
// needs a qshift:ignore line with its reason, or the badge on GitHub drops
func TestOwnRepoGradesAPlus(t *testing.T) {
	if testing.Short() {
		t.Skip("scans the whole repository")
	}
	var out, errOut bytes.Buffer
	code := cmdScan([]string{"../.."}, &out, &errOut)
	if code != 0 {
		t.Fatalf("scan exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Grade A+ (CNSA 2.0 profile)") {
		t.Fatalf("own repository no longer grades A+:\n%s", out.String())
	}
}

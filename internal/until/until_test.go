package until

import "testing"

func TestFromReasonAndExpired(t *testing.T) {
	cases := []struct{ in, date, rest string }{
		{"until=2027-06-30 legacy scanners at the plant", "2027-06-30", "legacy scanners at the plant"},
		{"legacy scanners until=2027-06-30 at the plant", "2027-06-30", "legacy scanners at the plant"},
		{"cache key only", "", "cache key only"},
		{"runs until=soon", "soon", "runs"},
		{"until=2027-06-30", "2027-06-30", ""},
	}
	for _, c := range cases {
		d, r := FromReason(c.in)
		if d != c.date || r != c.rest {
			t.Errorf("%q: got %q %q, want %q %q", c.in, d, r, c.date, c.rest)
		}
	}
	old := Today
	defer func() { Today = old }()
	Today = func() string { return "2027-06-30" }
	if Expired("2027-06-30") || !Expired("2027-06-29") || Expired("") {
		t.Error("the given day still holds, the day before has expired, no date never expires")
	}
	if Check("2027-02-30") == nil || Check("2027-6-1") == nil || Check("2027-06-01") != nil {
		t.Error("Check takes only real dates written YYYY-MM-DD")
	}
}

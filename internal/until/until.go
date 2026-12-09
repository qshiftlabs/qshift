// Package until holds the expiry dates of suppressions: a qshift:ignore comment with until=YYYY-MM-DD,
// or a suppress entry in .qshift.yml with until. After that day the finding counts again.
package until

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Today is the day expiry dates are compared with, in UTC; a variable so tests can set it
var Today = func() string { return time.Now().UTC().Format(time.DateOnly) }

// Check reports an error when s is not a date written YYYY-MM-DD
func Check(s string) error {
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return fmt.Errorf("until %q is not a date written YYYY-MM-DD", s)
	}
	return nil
}

// Expired reports whether a suppression valid until date no longer holds; the date itself still counts
func Expired(date string) bool {
	return date != "" && Today() > date
}

var tokenRe = regexp.MustCompile(`(?:^|\s)until=(\S*)`)

// FromReason takes an until=YYYY-MM-DD word out of a suppression comment's reason: the date as written
// (checked by the caller) and the reason without it
func FromReason(reason string) (date, rest string) {
	m := tokenRe.FindStringSubmatchIndex(reason)
	if m == nil {
		return "", reason
	}
	date = reason[m[2]:m[3]]
	rest = strings.Join(strings.Fields(reason[:m[0]]+" "+reason[m[1]:]), " ")
	return date, rest
}

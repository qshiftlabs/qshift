package deadlines

import (
	"regexp"
	"testing"
)

// a day, a month or a year
var dateRe = regexp.MustCompile(`^\d{4}(-\d{2}(-\d{2})?)?$`)

func TestAll(t *testing.T) {
	ms := All()
	if len(ms) < 4 {
		t.Fatalf("%d milestones", len(ms))
	}
	for i, m := range ms {
		if m.At().IsZero() || m.Label == "" || m.Text == "" || m.Source == "" {
			t.Errorf("milestone %d incomplete: %+v", i, m)
		}
		if i > 0 && m.At().Before(ms[i-1].At()) {
			t.Errorf("milestone %d out of order", i)
		}
	}
}

func TestEverything(t *testing.T) {
	items, checked := Everything()
	if checked == "" || len(items) < len(All())+10 {
		t.Fatalf("%d items, checked %q", len(items), checked)
	}
	seen := map[string]bool{}
	kinds := map[string]bool{"requirement": true, "in effect": true, "recommendation": true, "vendor goal": true}
	for i, it := range items {
		if !dateRe.MatchString(it.Date) || it.Jurisdiction == "" || it.Body == "" || it.Text == "" || it.URL == "" || !kinds[it.Kind] {
			t.Errorf("item %d incomplete: %+v", i, it)
		}
		if i > 0 && it.Date < items[i-1].Date {
			t.Errorf("item %d out of order", i)
		}
		if seen[it.Date+it.Text] {
			t.Errorf("item %d listed twice: %s", i, it.Text)
		}
		seen[it.Date+it.Text] = true
	}
}

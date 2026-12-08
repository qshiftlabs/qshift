package deadlines

import "testing"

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

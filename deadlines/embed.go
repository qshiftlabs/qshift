// Package deadlines holds the CNSA 2.0 and NIST dates shown in reports and on the website.
package deadlines

import (
	_ "embed"
	"encoding/json"
	"time"
)

//go:embed milestones.json
var raw []byte

// Milestone is one dated requirement.
type Milestone struct {
	Date     string `json:"date"`
	Label    string `json:"label"`
	Short    string `json:"short"`
	Text     string `json:"text"`
	Source   string `json:"source"`
	Timeline bool   `json:"timeline"`
	Low      bool   `json:"low"`
}

// At is the milestone date at midnight UTC.
func (m Milestone) At() time.Time {
	t, _ := time.Parse("2006-01-02", m.Date)
	return t
}

// All returns the milestones in date order.
func All() []Milestone {
	var f struct {
		Milestones []Milestone `json:"milestones"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		panic("deadlines/milestones.json: " + err.Error())
	}
	return f.Milestones
}

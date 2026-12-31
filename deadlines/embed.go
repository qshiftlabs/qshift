// Package deadlines holds the CNSA 2.0 and NIST dates shown in reports and on the website.
package deadlines

import (
	_ "embed"
	"encoding/json"
	"sort"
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

//go:embed global.json
var globalRaw []byte

// Item is one dated post-quantum step of a government, standards body or vendor
type Item struct {
	Date         string `json:"date"`
	Jurisdiction string `json:"jurisdiction"`
	Body         string `json:"body"`
	Document     string `json:"document"`
	// Kind is requirement, in effect, recommendation or vendor goal
	Kind  string `json:"kind"`
	Scope string `json:"scope,omitempty"`
	Text  string `json:"text"`
	URL   string `json:"url"`
}

// sources of the milestones, by their Source
var milestoneSources = map[string]Item{
	"CNSSP 15":                  {Jurisdiction: "United States", Body: "CNSS and NSA (CNSA 2.0)", Document: "CNSSP 15 and the CNSA 2.0 FAQ", Scope: "National Security Systems", URL: "https://www.cnss.gov/CNSS/issuances/Policies.cfm"},
	"NIST transition timelines": {Jurisdiction: "United States", Body: "NIST", Document: "NIST cryptographic algorithm transition timelines (30 Dec 2026, replacing the dates of SP 800-131A and NIST IR 8547)", Scope: "Systems that follow NIST standards", URL: "https://csrc.nist.gov/projects/crypto-transitions/timelines"},
}

// Everything returns the milestones and the dates by country and vendor in date order, and the day the
// country list was last checked against its sources
func Everything() ([]Item, string) {
	var g struct {
		Checked string `json:"checked"`
		Items   []Item `json:"items"`
	}
	if err := json.Unmarshal(globalRaw, &g); err != nil {
		panic("deadlines/global.json: " + err.Error())
	}
	out := g.Items
	listed := map[string]bool{}
	for _, it := range out {
		listed[it.Date+it.Text] = true
	}
	for _, m := range All() {
		//global.json may list a milestone itself, with its own kind and scope
		if listed[m.Date+m.Text] {
			continue
		}
		it := milestoneSources[m.Source]
		it.Date, it.Kind, it.Text = m.Date, "requirement", m.Text
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out, g.Checked
}

// Package sarif writes SARIF 2.1.0 for GitHub code scanning and other tools.
package sarif

import (
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
)

const (
	schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	version   = "2.1.0"
	infoURI   = "https://qshiftlabs.com"
)

type log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool     `json:"tool"`
	Results []result `json:"results"`
	// properties.coverage says what the scan left out (model.Coverage)
	Properties map[string]any `json:"properties,omitempty"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name           string           `json:"name"`
	Version        string           `json:"version"`
	InformationURI string           `json:"informationUri"`
	Rules          []ruleDescriptor `json:"rules"`
}

type ruleDescriptor struct {
	ID                   string         `json:"id"`
	ShortDescription     message        `json:"shortDescription"`
	FullDescription      message        `json:"fullDescription"`
	Help                 message        `json:"help"`
	DefaultConfiguration *config        `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type config struct {
	Level string `json:"level"`
}

type message struct {
	Text string `json:"text"`
}

type result struct {
	RuleID       string        `json:"ruleId"`
	RuleIndex    int           `json:"ruleIndex"`
	Level        string        `json:"level"`
	Message      message       `json:"message"`
	Locations    []location    `json:"locations"`
	Suppressions []suppression `json:"suppressions,omitempty"`
	// BaselineState is new or unchanged when the scan used a baseline file
	BaselineState string `json:"baselineState,omitempty"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type artifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type region struct {
	StartLine   int      `json:"startLine"`
	StartColumn int      `json:"startColumn,omitempty"`
	Snippet     *message `json:"snippet,omitempty"`
}

type suppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

// Level maps a finding level to a SARIF level.
func Level(l model.Level) string {
	switch l {
	case model.LevelCritical, model.LevelHigh:
		return "error"
	case model.LevelMedium:
		return "warning"
	default:
		return "note"
	}
}

// SecuritySeverity is the GitHub code scanning score (0.0 to 10.0) of a level.
func SecuritySeverity(l model.Level) string {
	switch l {
	case model.LevelCritical:
		return "9.0"
	case model.LevelHigh:
		return "7.5"
	case model.LevelMedium:
		return "5.0"
	case model.LevelInfo:
		return "2.0"
	default:
		return "0.0"
	}
}

// effective is the level a finding is reported at: a finding nobody can fix yet is only a note.
func effective(f model.Finding) model.Level {
	if f.Waits() {
		return model.LevelInfo
	}
	return f.Level
}

// fileURI turns a relative path into a URI reference: each segment percent-encoded, slashes kept.
// Endpoint locations (tls://h:443) are URIs already and do not come through here.
func fileURI(p string) string {
	parts := strings.Split(filepath.ToSlash(p), "/")
	for i, s := range parts {
		//a colon in the first segment would read as a scheme
		parts[i] = strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}
	return strings.Join(parts, "/")
}

// Write emits one run with the rules referenced by the findings. Findings at level ok are left out:
// they are good news, not alerts. A rule's security-severity is its highest level in this run, after
// the profile, downgrades and config levels.
func Write(w io.Writer, res *model.ScanResult, set *rules.Set) error {
	used := map[string]model.Level{}
	//probe and certificate findings have no YAML rule: their first finding describes them
	first := map[string]model.Finding{}
	for _, f := range res.Findings {
		if f.Level == model.LevelOK {
			continue
		}
		if l, ok := used[f.RuleID]; !ok || effective(f).Rank() > l.Rank() {
			used[f.RuleID] = effective(f)
		}
		if _, ok := first[f.RuleID]; !ok {
			first[f.RuleID] = f
		}
	}
	var ids []string
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	index := map[string]int{}
	descriptors := []ruleDescriptor{}
	for i, id := range ids {
		index[id] = i
		d := ruleDescriptor{ID: id, ShortDescription: message{id}, FullDescription: message{id}, Help: message{id}}
		if r := set.Get(id); r != nil {
			d.ShortDescription = message{r.Description}
			d.FullDescription = message{r.Description + ". " + r.Finding.CNSA2}
			d.Help = message{r.Finding.Fix}
			d.DefaultConfiguration = &config{Level(used[id])}
			d.Properties = map[string]any{
				"security-severity": SecuritySeverity(used[id]),
				"tags":              []string{"security", "cryptography", "post-quantum", r.Language},
			}
		} else if f, ok := first[id]; ok {
			d.ShortDescription = message{f.Description}
			d.FullDescription = message{f.Description}
			if f.Fix != "" {
				d.Help = message{f.Fix}
			}
			d.Properties = map[string]any{
				"security-severity": SecuritySeverity(used[id]),
				"tags":              []string{"security", "cryptography", "post-quantum", f.Kind},
			}
		}
		descriptors = append(descriptors, d)
	}

	results := []result{}
	for _, f := range res.Findings {
		if f.Level == model.LevelOK {
			continue
		}
		text := f.Algorithm
		if f.KeySize > 0 {
			text += " (" + strconv.Itoa(f.KeySize) + " bit)"
		}
		text += ": " + f.Description
		if f.CNSA2 != "" {
			text += ". " + f.CNSA2
		}
		loc := physicalLocation{ArtifactLocation: artifactLocation{URI: fileURI(f.Location.Path), URIBaseID: "%SRCROOT%"}}
		if f.Location.Endpoint != "" {
			loc = physicalLocation{ArtifactLocation: artifactLocation{URI: f.Location.Endpoint}}
		} else {
			loc.Region = &region{StartLine: max(f.Location.Line, 1), StartColumn: f.Location.Column}
			if f.Snippet != "" {
				loc.Region.Snippet = &message{f.Snippet}
			}
		}
		r := result{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     Level(effective(f)),
			Message:   message{text},
			Locations: []location{{PhysicalLocation: loc}},
		}
		if f.Suppressed {
			kind := "inSource"
			if f.SuppressedBy != "" {
				//from the config file, not a comment next to the code
				kind = "external"
			}
			r.Suppressions = []suppression{{Kind: kind, Justification: f.SuppressReason}}
		}
		if res.BaselineFile != "" {
			r.BaselineState = "new"
			if f.Baseline {
				r.BaselineState = "unchanged"
			}
		}
		results = append(results, r)
	}

	out := log{
		Schema:  schemaURI,
		Version: version,
		Runs: []run{{
			Tool:    tool{Driver: driver{Name: res.Tool, Version: res.Version, InformationURI: infoURI, Rules: descriptors}},
			Results: results,
		}},
	}
	if res.Coverage != nil {
		out.Runs[0].Properties = map[string]any{"coverage": res.Coverage}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

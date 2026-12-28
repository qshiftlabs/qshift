package source

import (
	"fmt"

	"github.com/qshiftlabs/qshift/internal/rules"
)

// exampleFile is the name a rule's examples are scanned as when the rule gives none
var exampleFile = map[string]string{
	"python":     "app.py",
	"csharp":     "App.cs",
	"javascript": "app.js",
	"java":       "App.java",
	"go":         "main.go",
	"c":          "main.c",
	"rust":       "main.rs",
	"php":        "index.php",
	"ruby":       "app.rb",
	"swift":      "App.swift",
	"conf":       "app.conf",
	"k8s":        "deploy.yaml",
	"shell":      "run.sh",
	"terraform":  "main.tf",
	"solidity":   "Contract.sol",
	"erlang":     "app.erl",
	"dart":       "main.dart",
	"lua":        "main.lua",
	"zig":        "main.zig",
}

// ExampleResult is the outcome of one rule's examples.
type ExampleResult struct {
	Rule     *rules.Rule
	Finds    int
	Skips    int
	Failures []string
}

// CheckExamples scans each example of r as a file of its own with only r active: every finds entry must
// give a finding of r, no skips entry may. A rule without examples gives nil.
func CheckExamples(r *rules.Rule) *ExampleResult {
	e := r.Examples
	if e == nil {
		return nil
	}
	name := e.File
	if name == "" {
		name = exampleFile[r.Language]
	}
	found := func(code string) bool {
		for _, f := range ScanFile(name, r.Language, []byte(code), []*rules.Rule{r}) {
			if f.RuleID == r.ID {
				return true
			}
		}
		return false
	}
	res := &ExampleResult{Rule: r, Finds: len(e.Finds), Skips: len(e.Skips)}
	for i, code := range e.Finds {
		if !found(code) {
			res.Failures = append(res.Failures, fmt.Sprintf("finds %d gave no finding:\n%s", i+1, code))
		}
	}
	for i, code := range e.Skips {
		if found(code) {
			res.Failures = append(res.Failures, fmt.Sprintf("skips %d gave a finding:\n%s", i+1, code))
		}
	}
	return res
}

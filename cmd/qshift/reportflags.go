package main

import (
	"flag"
	"fmt"

	"github.com/qshiftlabs/qshift/internal/grade"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/report/cbom"
)

// reportFlags are the output, profile and --fail-on flags of scan and probe
type reportFlags struct {
	format, jsonPath, sarifPath, cbomPath, cbomVersion *string
	htmlPath, title, mdPath, failOn, profile           *string
	cqPath                                             *string
	subName, subVersion, subType, subID                *string
}

func addReportFlags(fs *flag.FlagSet) *reportFlags {
	return &reportFlags{
		format:      fs.String("format", "text", "stdout format: text, json, sarif, cbom or markdown"),
		jsonPath:    fs.String("json", "", "also write JSON to this file"),
		sarifPath:   fs.String("sarif", "", "also write SARIF 2.1.0 to this file"),
		cbomPath:    fs.String("cbom", "", "also write a CycloneDX CBOM to this file"),
		cbomVersion: fs.String("cbom-version", "1.6", "CycloneDX version of the CBOM: 1.6 or 1.7"),
		subType:     fs.String("subject-type", "", "CBOM: what it describes: product, deployment, service or system"),
		subID:       fs.String("subject-id", "", "CBOM: its identifier, a package URL for a product (pkg:github/acme/app@1.2), a tag URI for the others (tag:acme.com,2027:app)"),
		subName:     fs.String("subject-name", "", "CBOM: its name (default: the folder)"),
		subVersion:  fs.String("subject-version", "", "CBOM: its version"),
		htmlPath:    fs.String("html", "", "also write a self-contained HTML report to this file"),
		title:       fs.String("title", "", "name shown on the HTML report (default: the folder or the servers)"),
		mdPath:      fs.String("markdown", "", "also write a short Markdown summary to this file"),
		cqPath:      fs.String("codequality", "", "also write a GitLab Code Quality report to this file (findings in merge requests)"),
		failOn:      fs.String("fail-on", "", "exit 1 when a finding at this level or worse exists: critical, high or medium"),
		profile:     fs.String("profile", grade.ProfileCNSA2, "grading profile: cnsa2 (NSA CNSA 2.0), nist (NIST FIPS 203, 204, 205), eu (ECCG Agreed Cryptographic Mechanisms 3.0) or sa (Saudi NCA NCS-2:2026)"),
	}
}

// check reads the profile and the --fail-on level and refuses an unknown format or CBOM version
func (f *reportFlags) check() (string, model.Level, error) {
	profile, err := grade.ParseProfile(*f.profile)
	if err != nil {
		return "", "", err
	}
	threshold, err := parseFailOn(*f.failOn)
	if err != nil {
		return "", "", err
	}
	switch *f.format {
	case "text", "json", "sarif", "cbom", "markdown":
	default:
		return "", "", fmt.Errorf("unknown format %q", *f.format)
	}
	if *f.cbomVersion != "1.6" && *f.cbomVersion != "1.7" {
		return "", "", fmt.Errorf("unknown CBOM version %q: use 1.6 or 1.7", *f.cbomVersion)
	}
	if err := f.subject().Check(); err != nil {
		return "", "", err
	}
	return profile, threshold, nil
}

func (f *reportFlags) subject() cbom.Subject {
	return cbom.Subject{Name: *f.subName, Version: *f.subVersion, Type: *f.subType, ID: *f.subID}
}

func (f *reportFlags) opts(threshold model.Level, linkBase string) outputOpts {
	return outputOpts{format: *f.format, jsonPath: *f.jsonPath, sarifPath: *f.sarifPath, cbomPath: *f.cbomPath, cbomVersion: *f.cbomVersion, cbomAbout: f.subject(),
		htmlPath: *f.htmlPath, title: *f.title, mdPath: *f.mdPath, cqPath: *f.cqPath, linkBase: linkBase, threshold: threshold}
}

// parseFailOn reads a --fail-on level; empty means no level
func parseFailOn(s string) (model.Level, error) {
	if s == "" {
		return "", nil
	}
	l, err := model.ParseLevel(s)
	if err == nil && l != model.LevelCritical && l != model.LevelHigh && l != model.LevelMedium {
		err = fmt.Errorf("--fail-on must be critical, high or medium, not %s", s)
	}
	return l, err
}

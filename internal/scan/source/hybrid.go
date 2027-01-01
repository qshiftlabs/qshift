package source

import (
	"path"
	"regexp"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

var (
	hybridPath = regexp.MustCompile(`(?i)hybrid|composite`)
	pqInFile   = regexp.MustCompile(`(?i)ml-?kem|kyber|ml-?dsa|dilithium|x-?wing`)
)

// hybridName is a file or folder that is nothing but such a scheme: hybrid, hybrid_kem, composite-signatures. What
// stands next to it counts too; hybrid-cloud and CompositeAuth say less.
var hybridName = regexp.MustCompile(`(?i)^(?:(?:pqc?|ml-?kem|ml-?dsa|kyber|dilithium|x-?25519|x-?wing|ecdh|ecdsa|rsa|p|kems?|sigs?|keys?|crypto|tls)\d*[-_]?)*(?:hybrid|composite)(?:[-_]?(?:kems?|kex|sigs?|signatures?|signers?|keys?|pqc?|crypto|schemes?|tls|hpke))*$`)

// hybridFolder is the folder whose code can hold the other half: the one named so, or the one of a file named so
func hybridFolder(rel string) (string, bool) {
	dir := path.Dir(rel)
	for d := dir; d != "." && d != "/"; d = path.Dir(d) {
		if hybridName.MatchString(path.Base(d)) {
			return d, true
		}
	}
	base := path.Base(rel)
	return dir, hybridName.MatchString(strings.TrimSuffix(base, path.Ext(base)))
}

// namesHybrid reports a path whose file or own folder is named after such a scheme
func namesHybrid(rel string) bool {
	_, ok := hybridFolder(rel)
	return ok || hybridPath.MatchString(path.Base(rel)) || hybridPath.MatchString(path.Base(path.Dir(rel)))
}

// HybridNote is added to a classic use that is one half of a hybrid scheme.
const HybridNote = " This code builds a hybrid or composite scheme with a post-quantum algorithm, so this is its classic half: the post-quantum half protects it."

// MarkHybrid turns quantum-vulnerable source findings into notes when they sit in a file whose path names a
// hybrid or composite scheme and the code there uses ML-KEM, ML-DSA, Kyber, Dilithium or X-Wing: the file itself, or the
// folder when it or the file is named after the scheme alone (hybridName). A comment is no use.
func MarkHybrid(fs []model.Finding, list []walk.File, onSkip func(string, error)) {
	folders, single := map[string]bool{}, map[string]bool{}
	for _, f := range fs {
		if f.Kind != model.KindSource || f.Level != model.LevelCritical || !namesHybrid(f.Location.Path) {
			continue
		}
		single[f.Location.Path] = true
		if d, ok := hybridFolder(f.Location.Path); ok {
			folders[d] = true
		}
	}
	if len(single) == 0 {
		return
	}
	//the folders a file is in that count
	above := func(rel string, each func(string)) {
		for d := path.Dir(rel); ; d = path.Dir(d) {
			if folders[d] && (d == path.Dir(rel) || hybridName.MatchString(path.Base(d))) {
				each(d)
			}
			if d == "." || d == "/" {
				return
			}
		}
	}
	var files []walk.File
	for _, f := range list {
		want := single[f.Rel]
		above(f.Rel, func(string) { want = true })
		if want && Language(f.Entry.Name()) != "" {
			files = append(files, f)
		}
	}
	hybrid := map[string]bool{}
	walk.Read(files, maxFileBytes, onSkip, func(f walk.File, content []byte) {
		_, code, _ := splitComments(commentKey(f.Rel, LanguageOf(f.Rel)), SplitLines(Decode(content)))
		if pqInFile.MatchString(strings.Join(code, "\n")) {
			hybrid[f.Rel] = true
			above(f.Rel, func(d string) { hybrid[d+"/"] = true })
		}
	})
	for i := range fs {
		f := &fs[i]
		if f.Kind != model.KindSource || f.Level != model.LevelCritical || !single[f.Location.Path] {
			continue
		}
		d, ok := hybridFolder(f.Location.Path)
		if hybrid[f.Location.Path] || ok && hybrid[d+"/"] {
			f.Level = model.LevelInfo
			f.Description += HybridNote
		}
	}
}

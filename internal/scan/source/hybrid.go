package source

import (
	"path"
	"regexp"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

var (
	hybridPath = regexp.MustCompile(`(?i)hybrid|composite`)
	pqInFile   = regexp.MustCompile(`(?i)ml-?kem|kyber|ml-?dsa|dilithium|x-?wing`)
)

// HybridNote is added to a classic use that is one half of a hybrid scheme.
const HybridNote = " This code builds a hybrid or composite scheme with a post-quantum algorithm, so this is its classic half: the post-quantum half protects it."

// MarkHybrid turns quantum-vulnerable source findings into notes when they sit in a file whose path names a
// hybrid or composite scheme and whose folder has code that uses ML-KEM, ML-DSA, Kyber, Dilithium or X-Wing.
func MarkHybrid(fs []model.Finding, list []walk.File, onSkip func(string, error)) {
	dirs := map[string]bool{}
	for _, f := range fs {
		if f.Kind == model.KindSource && f.Level == model.LevelCritical && hybridPath.MatchString(f.Location.Path) {
			dirs[path.Dir(f.Location.Path)] = true
		}
	}
	if len(dirs) == 0 {
		return
	}
	var files []walk.File
	for _, f := range list {
		if dirs[path.Dir(f.Rel)] && Language(f.Entry.Name()) != "" {
			files = append(files, f)
		}
	}
	hybrid := map[string]bool{}
	walk.Read(files, maxFileBytes, onSkip, func(f walk.File, content []byte) {
		if pqInFile.Match(content) {
			hybrid[path.Dir(f.Rel)] = true
		}
	})
	for i := range fs {
		if f := &fs[i]; f.Kind == model.KindSource && f.Level == model.LevelCritical && hybridPath.MatchString(f.Location.Path) &&
			hybrid[path.Dir(f.Location.Path)] {
			f.Level = model.LevelInfo
			f.Description += HybridNote
		}
	}
}

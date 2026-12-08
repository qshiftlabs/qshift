package rules

import (
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// needles are words of which every match of a rule contains at least one; a file without any of them
// cannot match, which is checked with a plain substring search before the patterns run line by line
type needles struct {
	exact []string
	// fold are lower case words matched without regard to case
	fold []string
}

// minNeedle is the shortest word worth searching for: shorter ones are in almost every file
const minNeedle = 3

// needlesOf returns the words for a set of patterns, ok false when one pattern has none
func needlesOf(patterns []string) (needles, bool) {
	var n needles
	for _, p := range patterns {
		re, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			return needles{}, false
		}
		set, ok := required(re.Simplify())
		if !ok {
			return needles{}, false
		}
		for _, l := range set {
			if l.fold {
				n.fold = append(n.fold, l.s)
			} else {
				n.exact = append(n.exact, l.s)
			}
		}
	}
	return n, true
}

type lit struct {
	s    string
	fold bool
}

// required finds words of which every match of re contains one; ok false when there is no such set
func required(re *syntax.Regexp) ([]lit, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		s := string(re.Rune)
		fold := re.Flags&syntax.FoldCase != 0
		if fold {
			s = strings.ToLower(s)
		}
		if utf8.RuneCountInString(s) < minNeedle {
			return nil, false
		}
		return []lit{{s, fold}}, true
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min < 1 {
			return nil, false
		}
		return required(re.Sub[0])
	case syntax.OpConcat:
		//every part must match: the part whose words are the longest gives the best filter
		var best []lit
		bestLen := 0
		for _, sub := range re.Sub {
			set, ok := required(sub)
			if !ok {
				continue
			}
			if l := shortest(set); l > bestLen {
				best, bestLen = set, l
			}
		}
		return best, best != nil
	case syntax.OpAlternate:
		var all []lit
		for _, sub := range re.Sub {
			set, ok := required(sub)
			if !ok {
				return nil, false
			}
			all = append(all, set...)
		}
		return all, true
	}
	return nil, false
}

func shortest(set []lit) int {
	n := -1
	for _, l := range set {
		if c := utf8.RuneCountInString(l.s); n < 0 || c < n {
			n = c
		}
	}
	return n
}

// anyIn reports whether text, or lower for the case-free words, contains one of the words
func (n needles) anyIn(text, lower string) bool {
	for _, s := range n.exact {
		if strings.Contains(text, s) {
			return true
		}
	}
	for _, s := range n.fold {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

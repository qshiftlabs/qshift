// Package rulefiles embeds the built-in detection rules (one folder per language).
package rulefiles

import "embed"

//go:embed */*.yaml
var FS embed.FS

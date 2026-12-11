// Package rulefiles embeds the built-in detection rules (one folder per language).
package rulefiles

import "embed"

//go:embed */*.yaml
var FS embed.FS

// Inventory embeds the inventory rules (inventory/<language>/*.yaml): cryptography that is fine to
// keep, listed in the CBOM only.
//
//go:embed inventory/*/*.yaml
var Inventory embed.FS

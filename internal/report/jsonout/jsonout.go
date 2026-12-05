// Package jsonout writes the raw ScanResult as JSON.
package jsonout

import (
	"encoding/json"
	"io"

	"github.com/qshiftlabs/qshift/internal/model"
)

// Write encodes the result with indentation.
func Write(w io.Writer, res *model.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

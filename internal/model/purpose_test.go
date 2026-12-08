package model

import "testing"

func TestPurposeOf(t *testing.T) {
	for prim, want := range map[string]string{
		"key-agreement": PurposeKeyExchange, "key-agree": PurposeKeyExchange, "kem": PurposeKeyExchange, "signature": PurposeSignature,
		"signature-or-key-agreement": PurposeEither, "kem-or-signature": PurposeEither, "signature-or-kem": PurposeEither,
		"hash": "", "cipher": "", "protocol": "", "": "",
	} {
		if got := PurposeOf(prim); got != want {
			t.Errorf("%s: %q, want %q", prim, got, want)
		}
		if want != "" && PurposeNote(want) == "" {
			t.Errorf("no note for %s", want)
		}
	}
}

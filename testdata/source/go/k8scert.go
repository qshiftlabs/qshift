package streaming

import (
	k8scert "k8s.io/client-go/util/cert"
)

func newCert(host string) ([]byte, []byte, error) {
	return k8scert.GenerateSelfSignedCertKey(host, nil, nil)
}

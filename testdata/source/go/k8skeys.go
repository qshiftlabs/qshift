package control

import (
	"github.com/rancher/dynamiclistener/factory"
	certutil "github.com/rancher/dynamiclistener/cert"
	"k8s.io/client-go/util/keyutil"
)

func keys(path string) error {
	certutil.LoadOrGenerateKeyFile(path, false)
	keyutil.MakeEllipticPrivateKeyPEM()
	factory.GenCA()
	certutil.NewPrivateKey()
	keyutil.PrivateKeyFromFile(path)
	return nil
}

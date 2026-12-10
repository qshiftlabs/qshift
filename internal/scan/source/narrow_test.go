package source

import "testing"

func TestNarrowAlgorithm(t *testing.T) {
	cases := []struct{ group, line, want string }{
		{"MD5/SHA-1", `byte[] legacy = MessageDigest.getInstance("MD5").digest(payload);`, "MD5"},
		{"MD5/SHA-1", `h = hashlib.sha1(data)`, "SHA-1"},
		{"MD5/SHA-1", `md5(sha1(x))`, "MD5/SHA-1"},
		{"DES/3DES/RC4", `Cipher.getInstance("DESede/CBC/PKCS5Padding")`, "3DES"},
		{"DES/3DES/RC4", `Cipher.getInstance("DES/ECB/NoPadding")`, "DES"},
		{"DES/3DES/RC4", `block, _ := des.NewTripleDESCipher(key)`, "3DES"},
		{"DES/3DES/RC4", `block, _ := des.NewCipher(key)`, "DES"},
		{"RSA/DSA/EC/DH/EdDSA/XDH", `KeyPairGenerator.getInstance("DH");`, "DH"},
		{"RSA/DSA/EC/DH/EdDSA/XDH", `KeyPairGenerator.getInstance("EC");`, "EC"},
		{"RSA/DSA/EC/DH/EdDSA/XDH", `KeyPairGenerator.getInstance(alg);`, "RSA/DSA/EC/DH/EdDSA/XDH"},
		{"RSA/ECDSA/DSA/EdDSA", `Signature.getInstance("SHA256withDSA")`, "DSA"},
		{"RSA/ECDSA/DSA/EdDSA", `Signature.getInstance("SHA256withECDSA")`, "ECDSA"},
		{"RSA/ECDSA/DSA/EdDSA", `Signature.getInstance("Ed25519")`, "Ed25519"},
		{"ECDSA/ECDH", `priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`, "ECDSA"},
		{"EdDSA/XDH", `X25519PrivateKey.generate()`, "X25519"},
		{"RSA", `anything`, "RSA"},
		{"TLS 1.0/1.1", `SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);`, "TLS 1.0"},
		{"TLS 1.0/1.1", `MinVersion: tls.VersionTLS11,`, "TLS 1.1"},
		{"TLS 1.0/1.1", `ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)`, "TLS 1.1"},
		{"TLS 1.0/1.1", `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;`, "TLS 1.0, TLS 1.1"},
		{"DH/DSA", `EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);`, "DH"},
		{"DES/3DES/RC4", `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:AES256-SHA;`, "3DES"},
		{"ML-KEM-512/768 or ML-DSA-44/65", `static final String LEVEL = "ML-DSA-44";`, "ML-DSA-44"},
		{"ML-KEM-512/768 or ML-DSA-44/65", `KEM.getInstance("ML-KEM-768")`, "ML-KEM-768"},
		{"ML-KEM-512/768 or ML-DSA-44/65", `spec = NamedParameterSpec.ML_DSA_65;`, "ML-DSA-65"},
		{"ML-KEM-1024 or ML-DSA-87", `KeyPairGenerator.getInstance("ML-DSA-87").generateKeyPair();`, "ML-DSA-87"},
		{"ML-KEM-1024 or ML-DSA-87", `kem(ML_KEM_1024); sign(ML_DSA_87);`, "ML-KEM-1024 or ML-DSA-87"},
		{"ML-KEM-1024 or ML-DSA-87", `KeyPairGenerator.getInstance(alg)`, "ML-KEM-1024 or ML-DSA-87"},
		{"ML-KEM/ML-DSA (below CNSA 2.0) or other post-quantum", `ML-DSA-44`, "ML-KEM/ML-DSA (below CNSA 2.0) or other post-quantum"},
	}
	for _, c := range cases {
		if got := narrowAlgorithm(c.group, c.line); got != c.want {
			t.Errorf("narrowAlgorithm(%q, %q) = %q, want %q", c.group, c.line, got, c.want)
		}
	}
}

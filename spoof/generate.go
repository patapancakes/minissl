package spoof

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"time"

	_ "embed"
)

var (
	//go:embed data/intermediate.crt
	intermediateCertPEM []byte

	//go:embed data/authority.crt
	authorityCertPEM []byte
	//go:embed data/authority.key
	authorityKeyPEM []byte
)

func parseCertificatePEM(b []byte) *x509.Certificate {
	certBlock, _ := pem.Decode(b)
	cert, _ := x509.ParseCertificate(certBlock.Bytes)
	return cert
}

func parseKeyPEM(b []byte) *rsa.PrivateKey {
	keyBlock, _ := pem.Decode(b)
	key, _ := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	return key.(*rsa.PrivateKey)
}

var (
	intermediateCert = parseCertificatePEM(intermediateCertPEM)

	authorityCert = parseCertificatePEM(authorityCertPEM)
	authorityKey  = parseKeyPEM(authorityKeyPEM)

	IntermediateCerts = [...][]byte{authorityCert.Raw, intermediateCert.Raw}
)

func NewCertificate(host string, md5 bool) ([]byte, *rsa.PrivateKey) {
	template := x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"sslspoof"},
			OrganizationalUnit: []string{"pancakes at mooglepowered dot com"},
			CommonName:         host,
		},
		NotBefore:          intermediateCert.NotBefore,
		NotAfter:           time.Now().UTC().Add(time.Hour * 24 * 365 * 5),
		SignatureAlgorithm: x509.SHA1WithRSA,
	}
	if md5 {
		template.SignatureAlgorithm = x509.MD5WithRSA
	}

	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	cert, _ := createCertificate(rand.Reader, &template, authorityCert, &key.PublicKey, authorityKey)

	return cert, key
}

package ddr

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// tlsConfig checks the server the way RFC 9462 asks. Verified discovery
// needs a trusted chain and a certificate that names the plain resolver's IP
// address, which proves the resolver that pointed here is the one in control
// of it. A designation that qualifies as opportunistic is accepted without
// that, as it is the same private address plain DNS would have gone to.
//
// With pinned set the user named the server they expect, so the name is the
// trust anchor: the usual check of the chain and that name, nothing less.
//
// nameValid, when set, is called when the certificate is also valid for the
// designated name, which an expected server name could then rely on.
func tlsConfig(d Designation, roots *x509.CertPool, pinned bool, nameValid func()) *tls.Config {
	if pinned {
		return &tls.Config{ServerName: d.Target, MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	return &tls.Config{
		ServerName: d.Target,
		MinVersion: tls.VersionTLS12,
		// Verification is done below, the default one checks the name only.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if nameValid != nil && verifyNameCert(cs.PeerCertificates, d.Target, roots) == nil {
				nameValid()
			}
			err := verifyResolverCert(cs.PeerCertificates, d, roots)
			if err == nil || d.Opportunistic() {
				return nil
			}
			return fmt.Errorf("ddr: %s: %w", d, err)
		},
	}
}

func verifyNameCert(certs []*x509.Certificate, name string, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter})
	return err
}

func verifyResolverCert(certs []*x509.Certificate, d Designation, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
		return err
	}
	return certs[0].VerifyHostname(d.Resolver.String())
}

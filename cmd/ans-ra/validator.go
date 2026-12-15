package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/agentnameservice/ans/internal/adapter/cert"
	"github.com/agentnameservice/ans/internal/config"
	"github.com/agentnameservice/ans/internal/port"
)

func buildCertificateValidator(ctx context.Context, cfg config.CA, issuer port.ServerCertificateIssuer, identityCA *cert.SelfCA) (*cert.X509Validator, error) {
	selfIssuer := cfg.Server != nil && !cfg.Server.IsACME()
	if cfg.Validation.RootsFile == "" && !selfIssuer {
		return cert.NewX509Validator(cert.WithIdentityCA(identityCA)), nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system roots: %w", err)
	}
	var lists []*x509.RevocationList
	if cfg.Validation.RootsFile != "" {
		bundle, err := os.ReadFile(cfg.Validation.RootsFile)
		if err != nil {
			return nil, fmt.Errorf("read certificate roots: %w", err)
		}
		if !roots.AppendCertsFromPEM(bundle) {
			return nil, errors.New("certificate roots file contains no certificates")
		}
		for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
			if block.Type != "X509 CRL" {
				continue
			}
			list, err := x509.ParseRevocationList(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse configured CRL: %w", err)
			}
			lists = append(lists, list)
		}
	}
	// Selecting the self issuer explicitly trusts that issuer's root. It
	// does not disable verification or trust arbitrary caller-supplied roots.
	if selfIssuer {
		if issuer == nil {
			return nil, errors.New("self server issuer is not initialized")
		}
		pem, err := issuer.GetCACertificate(ctx)
		if err != nil {
			return nil, fmt.Errorf("load self server root: %w", err)
		}
		if !roots.AppendCertsFromPEM([]byte(pem)) {
			return nil, errors.New("self server issuer returned no root certificate")
		}
	}
	return cert.NewX509Validator(cert.WithTrustedRoots(roots), cert.WithIdentityCA(identityCA), cert.WithRevocationLists(lists)), nil
}

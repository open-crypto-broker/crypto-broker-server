package procedure

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
	"github.com/open-crypto-broker/crypto-broker-server/internal/cache"
	protobuf "github.com/open-crypto-broker/crypto-broker-server/internal/gen/cryptobroker/v1"
	"github.com/open-crypto-broker/crypto-broker-server/internal/kms"
	"github.com/open-crypto-broker/crypto-broker-server/internal/profile"
)

// SignCertificate defines the procedure for signing a certificate
type SignCertificate struct {
	cryptographicEngineNative *c10y.LibraryNative
	caCertCache               cache.Cache[string, *x509.Certificate]
}

// signCertificateRequest represents the input for the sign certificate method from the client
type signCertificateRequest struct {
	csr                   *x509.CertificateRequest
	caPrivateKey          any
	caCert                *x509.Certificate
	validNotBefore        *time.Time
	validNotAfter         *time.Time
	subject               *string
	CrlDistributionPoints []string
}

func NewSignCertificate(cryptographicEngineNative *c10y.LibraryNative, caCertCache cache.Cache[string, *x509.Certificate]) *SignCertificate {
	return &SignCertificate{cryptographicEngineNative: cryptographicEngineNative, caCertCache: caCertCache}
}

// Execute executes the sign certificate procedure
func (procedure *SignCertificate) Execute(req *protobuf.SignCertificateRequest) (*protobuf.SignCertificateResponse, error) {
	reqProfile, err := profile.Retrieve(req.GetProfile())
	if err != nil {
		return nil, ArgumentError("could not retrieve profile, err: %w", err)
	}

	input, err := procedure.parseRawSignRequest(req)
	if err != nil {
		return nil, ArgumentError("error parsing request data: %w", err)
	}

	signatureAlgorithm, err := certificateSignatureAlgorithm(input.caPrivateKey, reqProfile)
	if err != nil {
		return nil, err
	}

	clientCRTRaw, err := procedure.signCertificate(input, reqProfile)
	if err != nil {
		return nil, fmt.Errorf("error while signing data: %w", err)
	}

	resp := &protobuf.SignCertificateResponse{
		Metadata: req.GetMetadata(),
		Descriptor_: &protobuf.CryptoDescriptor{
			Profile:   reqProfile.Name,
			Operation: "SignCertificate",
			Algorithm: c10y.SignatureAlgorithmOIDName(signatureAlgorithm),
		},
	}
	switch req.GetOutputFormat() {
	case protobuf.SignOutputFormat_SIGN_OUTPUT_FORMAT_PEM:
		block := &pem.Block{Type: "CERTIFICATE", Bytes: clientCRTRaw}
		resp.SignedCertificate = &protobuf.SignCertificateResponse_Pem{
			Pem: string(pem.EncodeToMemory(block)),
		}
	case protobuf.SignOutputFormat_SIGN_OUTPUT_FORMAT_DER:
		resp.SignedCertificate = &protobuf.SignCertificateResponse_Der{
			Der: clientCRTRaw,
		}
	default:
		resp.SignedCertificate = &protobuf.SignCertificateResponse_Der{
			Der: clientCRTRaw,
		}
	}

	return resp, nil
}

// signCertificate contains logic that signs CSR and returns signed certificate or non-nil error if any.
func (procedure *SignCertificate) signCertificate(req signCertificateRequest, p profile.Profile) (certDER []byte, err error) {
	type signer interface {
		SignCertificate(c10y.SignCertificateInput) ([]byte, error)
	}

	settings := profile.Settings()
	var s signer
	switch settings.CryptoLibrary {
	case c10y.LibNative:
		s = procedure.cryptographicEngineNative
	default:
		return nil, ArgumentError("unknown '%s' cryptographic engine, available values: %v",
			settings.CryptoLibrary, c10y.SupportedCryptographicLibraries)
	}

	var subject string
	if req.subject != nil {
		subject = *req.subject
	}

	if err = c10y.ValidatePublicKey(req.csr.PublicKey, keySizeConstraints(p.API.SignCertificate.SubjectPublicKeyInfo)); err != nil {
		if errors.Is(err, c10y.ErrMissingKeyConstraints) {
			return nil, ArgumentError("SignCertificate profile does not allow the CSR public key algorithm: %w", err)
		}

		return nil, ArgumentError("invalid public key, err: %w", err)
	}

	signatureAlgorithm, err := certificateSignatureAlgorithm(req.caPrivateKey, p)
	if err != nil {
		return nil, err
	}

	if err = c10y.ValidatePrivateKey(req.caPrivateKey, keySizeConstraints(p.API.SignCertificate.SignatureAlgorithm)); err != nil {
		if errors.Is(err, c10y.ErrMissingKeyConstraints) {
			return nil, ArgumentError("SignCertificate profile does not allow the CA private key algorithm: %w", err)
		}

		return nil, ArgumentError("CA private key does not satisfy SignCertificate profile constraints: %w", err)
	}

	now := time.Now().UTC()
	notBeforeConstraint := now.Add(p.API.SignCertificate.Validity.NotBeforeOffset)
	notAfterConstraint := now.Add(p.API.SignCertificate.Validity.NotAfterOffset)

	if req.validNotBefore != nil && req.validNotBefore.Before(notBeforeConstraint) {
		return nil, fmt.Errorf("certificate validity (valid not before) %s is earlier than the allowed by the profile %s", req.validNotBefore.String(), notBeforeConstraint.String())
	}

	if req.validNotAfter != nil && req.validNotAfter.After(notAfterConstraint) {
		return nil, fmt.Errorf("certificate end validity (valid not after) %s is later than the allowed by the profile %s", req.validNotAfter.String(), notAfterConstraint.String())
	}

	var finalKU x509.KeyUsage
	for _, ku := range p.API.SignCertificate.KeyUsage {
		finalKU |= ku
	}

	input := c10y.SignCertificateInput{
		KeyUsage:              finalKU,
		ExtendedKeyUsage:      p.API.SignCertificate.ExtendedKeyUsage,
		NotBefore:             now.Add(p.API.SignCertificate.Validity.NotBeforeOffset),
		NotAfter:              now.Add(p.API.SignCertificate.Validity.NotAfterOffset),
		CSR:                   req.csr,
		CACert:                req.caCert,
		PrivateKey:            req.caPrivateKey,
		Subject:               subject,
		CrlDistributionPoints: req.CrlDistributionPoints,
		IsCA:                  p.API.SignCertificate.BasicConstraints.CA,
		PathLenConstraint:     p.API.SignCertificate.BasicConstraints.PathLenConstraint,
		SignatureAlgorithm:    signatureAlgorithm,
		SKIHashAlg:            p.API.SignCertificate.SKIHashAlg,
	}

	if req.validNotBefore != nil {
		input.NotBefore = req.validNotBefore.UTC()
	}
	if req.validNotAfter != nil {
		input.NotAfter = req.validNotAfter.UTC()
	}

	return s.SignCertificate(input)
}

func certificateSignatureAlgorithm(key any, p profile.Profile) (x509.SignatureAlgorithm, error) {
	algorithm, concreteAlgorithm, _, err := c10y.KeyAlgorithmAndSize(key)
	if err != nil {
		return 0, ArgumentError("SignCertificate profile cannot determine the CA key algorithm: %w", err)
	}

	entry, ok := p.API.SignCertificate.SignatureAlgorithm[algorithm]
	if !ok {
		return 0, ArgumentError("SignCertificate profile does not allow CA key algorithm %q", algorithm)
	}

	signatureAlgorithm, err := c10y.ComposeSignatureAlgorithm(concreteAlgorithm, entry.HashAlg)
	if err != nil {
		return 0, ArgumentError("invalid SignCertificate profile signature algorithm: %w", err)
	}

	return signatureAlgorithm, nil
}

func keySizeConstraints(entries map[c10y.Algorithm]profile.AlgorithmEntry) map[c10y.Algorithm]c10y.BitSizeConstraints {
	constraints := make(map[c10y.Algorithm]c10y.BitSizeConstraints, len(entries))
	for algorithm, entry := range entries {
		constraints[algorithm] = c10y.BitSizeConstraints{
			MinKeySize: entry.MinKeySize,
			MaxKeySize: entry.MaxKeySize,
		}
	}

	return constraints
}

// parseRawSignRequest parses the request and returns the signClientInput
func (procedure *SignCertificate) parseRawSignRequest(req *protobuf.SignCertificateRequest) (signCertificateRequest, error) {
	block, _ := pem.Decode([]byte(req.GetCsr()))
	if block == nil {
		return signCertificateRequest{}, ArgumentError("could not decode CSR as PEM file")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return signCertificateRequest{}, ArgumentError("could not parse certificate request, err: %w", err)
	}

	rawCAPrivateKey, rawCACert, err := certificateSigningMaterial(req.GetKeySource(), req.GetCaCert())
	if err != nil {
		return signCertificateRequest{}, err
	}
	defer c10y.ZeroBytes(rawCAPrivateKey)

	caPrivateKey, err := c10y.ParsePrivateKeyFromPKCS8DER(rawCAPrivateKey)
	if err != nil {
		return signCertificateRequest{}, ArgumentError("could not parse private key, err: %w", err)
	}

	pemCACert := string(rawCACert)
	cert, ok := procedure.caCertCache.Get(pemCACert)
	if !ok {
		cert, err = c10y.ParseX509Cert([]byte(pemCACert))
		if err != nil {
			return signCertificateRequest{}, ArgumentError("could not parse x.509 CA cert, err: %w", err)
		}

		// TTL bound to the certificate's own validity: an expired CA cert must
		// not linger in the cache. cost=1 -> one slot per cached cert.
		if ttl := time.Until(cert.NotAfter); ttl > 0 {
			procedure.caCertCache.SetWithTTL(pemCACert, cert, 1, ttl)
		}
	}

	input := signCertificateRequest{
		csr:                   csr,
		caPrivateKey:          caPrivateKey,
		caCert:                cert,
		subject:               req.Subject,
		CrlDistributionPoints: req.GetCrlDistributionPoints(),
	}

	if req.ValidNotBefore != nil {
		startValidity := time.Unix(int64(req.GetValidNotBefore()), 0).UTC()
		input.validNotBefore = &startValidity
	}

	if req.ValidNotAfter != nil {
		endValidity := time.Unix(int64(req.GetValidNotAfter()), 0).UTC()
		input.validNotAfter = &endValidity
	}

	return input, nil
}

func certificateSigningMaterial(source *protobuf.SignKeySource, caCert string) ([]byte, []byte, error) {
	if source == nil || source.GetSingle() == nil {
		return nil, nil, ArgumentError("keySource.single is required")
	}

	single := source.GetSingle()
	rawKey := single.GetRawKey()
	if rawKey != nil {
		return bytes.Clone(rawKey), []byte(caCert), nil
	}

	keyID := single.GetKeyId()
	if keyID != "" {
		certificate, err := kms.GetCertificate(keyID)
		if err != nil {
			return nil, nil, ArgumentError("could not retrieve certificate signing material from KMS: %w", err)
		}
		return certificate.PrivateKey, certificate.CACert, nil
	}

	return nil, nil, ArgumentError("keySource.single must contain rawKey or keyId")
}

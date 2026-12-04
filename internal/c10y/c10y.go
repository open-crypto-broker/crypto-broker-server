// Package c10y stands for cryptography. Contains utilities related with cryptography.
package c10y

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"runtime"
	"time"
)

const (
	// LibNative predefined keyword for native cryptographic library (go std lib)
	LibNative = "native"
)

// predefined keywords for supported key usages
const (
	KeyUsageDigitalSignature  = "digitalSignature"
	KeyUsageContentCommitment = "contentCommitment"
	KeyUsageNonRepudiation    = "nonRepudiation"
	KeyUsageKeyEncipherment   = "keyEncipherment"
	KeyUsageDataEncipherment  = "dataEncipherment"
	KeyUsageKeyAgreement      = "keyAgreement"
	KeyUsageKeyCertSign       = "keyCertSign"
	KeyUsageCRLSign           = "cRLSign"
	KeyUsageEncipherOnly      = "encipherOnly"
	KeyUsageDecipherOnly      = "decipherOnly"
)

// predefined keywords for supported extended key usages
const (
	ExtKeyUsageServerAuth      = "serverAuth"
	ExtKeyUsageClientAuth      = "clientAuth"
	ExtKeyUsageCodeSigning     = "codeSigning"
	ExtKeyUsageEmailProtection = "emailProtection"
	ExtKeyUsageTimeStamping    = "timeStamping"
	ExtKeyUsageOCSPSigning     = "OCSPSigning"
)

// Hash holds the raw digest bytes produced by a hashing operation.
//
// Use ToHEX() to obtain the base-16 (lower-case) string representation.
// For example SHA-512 produces 64 bytes; ToHEX() returns a 128-character string.
type Hash []byte

// ToHEX returns the lower-case hexadecimal encoding of the digest.
func (h Hash) ToHEX() string {
	return hex.EncodeToString(h)
}

// SignAPIOpts represents all information required in certificate signing process provided from API call
type SignAPIOpts struct {
	CACert                *x509.Certificate
	PrivateKey            any
	CSR                   *x509.CertificateRequest
	Subject               string
	CrlDistributionPoints []string
	ValidNotBefore        *time.Time
	ValidNotAfter         *time.Time
}

// SignProfileOpts represents all information required in certificate signing process provided from profile
type SignProfileOpts struct {
	SignatureAlgorithm    x509.SignatureAlgorithm
	SKIHashAlg            Algorithm
	Validity              SignProfileValidity
	KeyUsage              []x509.KeyUsage
	ExtendedKeyUsage      []x509.ExtKeyUsage
	BasicConstraints      SignProfileBasicConstraints
	SubjectKeyConstraints map[Algorithm]BitSizeConstraints
}

type SignProfileValidity struct {
	NotBeforeOffset time.Duration
	NotAfterOffset  time.Duration
}

type SignProfileBasicConstraints struct {
	IsCA              bool
	PathLenConstraint int
}

// SupportedCryptographicLibraries predefined list of supported cryptographic libraries by c10y pkg
var SupportedCryptographicLibraries = []string{LibNative}

// SupportedKeyUsages predefined list of supported key usages
var SupportedKeyUsages = []string{KeyUsageKeyEncipherment, KeyUsageCRLSign, KeyUsageKeyCertSign, KeyUsageDataEncipherment,
	KeyUsageDecipherOnly, KeyUsageDigitalSignature, KeyUsageEncipherOnly, KeyUsageKeyAgreement, KeyUsageContentCommitment, KeyUsageNonRepudiation}

// SupportedExtKeyUsages predefined list of supported extended key usages
var SupportedExtKeyUsages = []string{ExtKeyUsageClientAuth, ExtKeyUsageCodeSigning, ExtKeyUsageEmailProtection,
	ExtKeyUsageOCSPSigning, ExtKeyUsageServerAuth, ExtKeyUsageTimeStamping}

// ParseX509Cert accepts raw certificate bytes in PEM format and parses it onto *x509.Certificate struct
func ParseX509Cert(rawCert []byte) (*x509.Certificate, error) {
	pemBlock, _ := pem.Decode(rawCert)
	if pemBlock == nil || pemBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("failed to decode PEM block containing certificate")
	}

	return x509.ParseCertificate(pemBlock.Bytes)
}

// ZeroBytes overwrites the contents of b with zeros.
//
// It is marked go:noinline and pins the slice with runtime.KeepAlive so the
// compiler cannot eliminate the writes as a dead store when b is not read
// afterwards. crypto/subtle exposes no public zeroing primitive, so this is the
// established manual pattern. Use it to scrub transient buffers (e.g. decoded
// PEM/DER) that held key material once they are no longer needed.
//
//go:noinline
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// ParsePrivateKeyFromPKCS8DER parses a PKCS#8 DER-encoded private key.
func ParsePrivateKeyFromPKCS8DER(key []byte) (any, error) {
	var element asn1.RawValue
	rest, err := asn1.Unmarshal(key, &element)
	if err != nil {
		return nil, fmt.Errorf("key must be PKCS#8 DER: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("key must be PKCS#8 DER without trailing data")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("key must be PKCS#8 DER: %w", err)
	}
	return parsedKey, nil
}

// ParsePublicKeyFromDER parses a DER-encoded SubjectPublicKeyInfo.
func ParsePublicKeyFromDER(key []byte) (any, error) {
	parsedKey, err := x509.ParsePKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("key must be SubjectPublicKeyInfo DER: %w", err)
	}
	return parsedKey, nil
}

// MapKeyUsageToExtension maps x509.KeyUsage to pkix.Extension or returns non-nil error if any
func MapKeyUsageToExtension(usage x509.KeyUsage) (pkix.Extension, error) {
	// x509.KeyUsage is a bitmask where bit 0 corresponds to digitalSignature, etc.
	// ASN.1 BIT STRING encodes bits MSB-first in each byte (bit 0 is 0x80).
	var bytes []byte
	var bitLen int
	for i := 0; i < 9; i++ {
		if usage&(1<<i) == 0 {
			continue
		}

		if i+1 > bitLen {
			bitLen = i + 1
		}

		byteIndex := i / 8
		bitInByte := i % 8
		for len(bytes) <= byteIndex {
			bytes = append(bytes, 0)
		}
		bytes[byteIndex] |= 0x80 >> bitInByte
	}

	bitString := asn1.BitString{Bytes: bytes, BitLength: bitLen}

	encoded, err := asn1.Marshal(bitString)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("failed to marshal key usage: %w", err)
	}

	return pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 15}, // OID for keyUsage
		Critical: true,
		Value:    encoded,
	}, nil
}

// MapStringToKeyUsage maps profile used keyword to x509.KeyUsage
func MapStringToKeyUsage(in string) (x509.KeyUsage, error) {
	switch in {
	case KeyUsageDigitalSignature:
		return x509.KeyUsageDigitalSignature, nil
	case KeyUsageContentCommitment, KeyUsageNonRepudiation:
		return x509.KeyUsageContentCommitment, nil
	case KeyUsageCRLSign:
		return x509.KeyUsageCRLSign, nil
	case KeyUsageKeyCertSign:
		return x509.KeyUsageCertSign, nil
	case KeyUsageDataEncipherment:
		return x509.KeyUsageDataEncipherment, nil
	case KeyUsageDecipherOnly:
		return x509.KeyUsageDecipherOnly, nil
	case KeyUsageEncipherOnly:
		return x509.KeyUsageEncipherOnly, nil
	case KeyUsageKeyAgreement:
		return x509.KeyUsageKeyAgreement, nil
	case KeyUsageKeyEncipherment:
		return x509.KeyUsageKeyEncipherment, nil
	default:
		return x509.KeyUsage(0), fmt.Errorf("unsupported key usage %s", in)
	}
}

// MapExtKeyUsage maps keyword to x509.ExtKeyUsage
func MapExtKeyUsage(in string) (x509.ExtKeyUsage, error) {
	switch in {
	case ExtKeyUsageServerAuth:
		return x509.ExtKeyUsageServerAuth, nil
	case ExtKeyUsageClientAuth:
		return x509.ExtKeyUsageClientAuth, nil
	case ExtKeyUsageCodeSigning:
		return x509.ExtKeyUsageCodeSigning, nil
	case ExtKeyUsageEmailProtection:
		return x509.ExtKeyUsageEmailProtection, nil
	case ExtKeyUsageTimeStamping:
		return x509.ExtKeyUsageTimeStamping, nil
	case ExtKeyUsageOCSPSigning:
		return x509.ExtKeyUsageOCSPSigning, nil
	default:
		return x509.ExtKeyUsage(0), fmt.Errorf("unsupported extended key usage: %s", in)
	}
}

// ComposeSignatureAlgorithm takes two Algorithms and compose x509.SignatureAlgorithm out of them.
// Returned value should be considered supported by crypto broker.
// Sometimes two Algorithms may be valid, but they would produce unsupported x509.SignatureAlgorithm value
// in that case function will return non-nil error.
func ComposeSignatureAlgorithm(signAlg, hashAlg Algorithm) (x509.SignatureAlgorithm, error) {
	switch signAlg {
	case MLDSA44, MLDSA65, MLDSA87:
		if hashAlg != "" {
			return 0, fmt.Errorf("HashAlg must be omitted for %s", signAlg)
		}

		return map[Algorithm]x509.SignatureAlgorithm{
			MLDSA44: x509.MLDSA44,
			MLDSA65: x509.MLDSA65,
			MLDSA87: x509.MLDSA87,
		}[signAlg], nil
	case ECDSA:
		if hashAlg == SHA_256 {
			return x509.ECDSAWithSHA256, nil
		}

		if hashAlg == SHA_384 {
			return x509.ECDSAWithSHA384, nil
		}

		if hashAlg == SHA_512 {
			return x509.ECDSAWithSHA512, nil
		}

		return 0, fmt.Errorf("unsupported hashing algorithm %s in conjunction with %s", hashAlg, signAlg)
	case RSA:
		if hashAlg == SHA_256 {
			return x509.SHA256WithRSA, nil
		}

		if hashAlg == SHA_384 {
			return x509.SHA384WithRSA, nil
		}

		if hashAlg == SHA_512 {
			return x509.SHA512WithRSA, nil
		}

		return 0, fmt.Errorf("unsupported hashing algorithm %s in conjunction with %s", hashAlg, signAlg)
	default:
		return 0, fmt.Errorf("unsupported signature algorithm that consist of following pair: %s and %s", signAlg, hashAlg)
	}
}

// SignatureAlgorithmOIDName returns the X.509 OID shortname for alg (e.g. "ecdsa-with-SHA512").
// Falls back to alg.String() for values not produced by ComposeSignatureAlgorithm.
func SignatureAlgorithmOIDName(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.ECDSAWithSHA256:
		return "ecdsa-with-SHA256"
	case x509.ECDSAWithSHA384:
		return "ecdsa-with-SHA384"
	case x509.ECDSAWithSHA512:
		return "ecdsa-with-SHA512"
	case x509.SHA256WithRSA:
		return "sha256WithRSAEncryption"
	case x509.SHA384WithRSA:
		return "sha384WithRSAEncryption"
	case x509.SHA512WithRSA:
		return "sha512WithRSAEncryption"
	case x509.MLDSA44:
		return "ML-DSA-44"
	case x509.MLDSA65:
		return "ML-DSA-65"
	case x509.MLDSA87:
		return "ML-DSA-87"
	default:
		return alg.String()
	}
}

type BitSizeConstraints struct {
	MinKeySize int
	MaxKeySize int
}

// ValidatePublicKey takes public key and validates it against given constraints map
func ValidatePublicKey(pubKey any, constraintsByAlg map[Algorithm]BitSizeConstraints) error {
	switch pkey := pubKey.(type) {
	case *mldsa.PublicKey:
		var algorithm Algorithm
		switch pkey.Parameters() {
		case mldsa.MLDSA44():
			algorithm = MLDSA44
		case mldsa.MLDSA65():
			algorithm = MLDSA65
		case mldsa.MLDSA87():
			algorithm = MLDSA87
		}

		constraints, ok := constraintsByAlg[algorithm]
		if !ok {
			return fmt.Errorf("%w for '%s' algorithm", ErrMissingKeyConstraints, algorithm)
		}

		bitSize := len(pkey.Bytes()) * 8
		if constraints.MinKeySize != 0 && bitSize < constraints.MinKeySize {
			return fmt.Errorf("expected public key to be at least %d size, got: %d", constraints.MinKeySize, bitSize)
		}

		if constraints.MaxKeySize != 0 && bitSize > constraints.MaxKeySize {
			return fmt.Errorf("expected public key to be at most %d size, got: %d", constraints.MaxKeySize, bitSize)
		}

		return nil
	case *ecdsa.PublicKey:
		constraints, ok := constraintsByAlg[ECDSA]
		if !ok {
			return fmt.Errorf("%w for '%s' algorithm", ErrMissingKeyConstraints, ECDSA)
		}

		params := pkey.Params()
		if params.BitSize < constraints.MinKeySize {
			return fmt.Errorf("expected public key to be at least %d size, got: %d",
				constraints.MinKeySize, params.BitSize)
		}

		if params.BitSize > constraints.MaxKeySize {
			return fmt.Errorf("expected public key to be at most %d size, got: %d",
				constraints.MaxKeySize, params.BitSize)
		}
		return nil

	case *rsa.PublicKey:
		constraints, ok := constraintsByAlg[RSA]
		if !ok {
			return fmt.Errorf("%w for '%s' algorithm", ErrMissingKeyConstraints, RSA)
		}

		bitSize := pkey.N.BitLen()
		if bitSize < constraints.MinKeySize {
			return fmt.Errorf("expected public key to be at least %d size, got: %d",
				constraints.MinKeySize, bitSize)
		}

		if bitSize > constraints.MaxKeySize {
			return fmt.Errorf("expected public key to be at most %d size, got: %d",
				constraints.MaxKeySize, bitSize)
		}
		return nil

	default:
		return fmt.Errorf("unsupported signature algorithm (public key) of type %T", pubKey)
	}
}

// ValidatePrivateKey takes private key and validates it against given constraints map
func ValidatePrivateKey(privKey any, constraintsByAlg map[Algorithm]BitSizeConstraints) error {
	switch pkey := privKey.(type) {
	case *mldsa.PrivateKey:
		return ValidatePublicKey(pkey.PublicKey(), constraintsByAlg)
	case *ecdsa.PrivateKey:
		constraints, ok := constraintsByAlg[ECDSA]
		if !ok {
			return fmt.Errorf("%w for '%s' algorithm", ErrMissingKeyConstraints, ECDSA)
		}

		params := pkey.Params()
		if params.BitSize < constraints.MinKeySize {
			return fmt.Errorf("expected private key to be at least %d size, got: %d",
				constraints.MinKeySize, params.BitSize)
		}

		if params.BitSize > constraints.MaxKeySize {
			return fmt.Errorf("expected private key to be at most %d size, got: %d",
				constraints.MaxKeySize, params.BitSize)
		}
		return nil

	case *rsa.PrivateKey:
		constraints, ok := constraintsByAlg[RSA]
		if !ok {
			return fmt.Errorf("%w for '%s' algorithm", ErrMissingKeyConstraints, RSA)
		}

		bitSize := pkey.N.BitLen()
		if bitSize < constraints.MinKeySize {
			return fmt.Errorf("expected private key to be at least %d size, got: %d",
				constraints.MinKeySize, bitSize)
		}

		if bitSize > constraints.MaxKeySize {
			return fmt.Errorf("expected private key to be at most %d size, got: %d",
				constraints.MaxKeySize, bitSize)
		}
		return nil

	default:
		return fmt.Errorf("unsupported private key algorithm of type %T", privKey)
	}
}

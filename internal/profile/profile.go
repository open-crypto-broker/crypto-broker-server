package profile

import (
	"crypto/x509"
	"time"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
)

// Profile represents profile concept.
// It should be obtained through Retrieve or Profiles.
type Profile struct {
	Name string
	API  ProfileAPI
}

type SettingsConfiguration struct {
	CryptoLibrary string
}

type ProfileAPI struct {
	SignCertificate ProfileAPISignCertificate
	HashData        ProfileAPIHashData
	SignData        ProfileAPISignData
	EncryptData     ProfileAPIEncryptData
}

type KMSConfiguration struct {
	Enabled bool
	Client  string
	Config  string
	Cache   bool
}

// Configured checks if kms is enabled
func (configuration KMSConfiguration) Configured() bool {
	return configuration.Enabled && configuration.Client != "" && configuration.Config != ""
}

type ProfileAPIHashData struct {
	HashAlg        c10y.Algorithm
	MinOutputBytes int
	MaxOutputBytes int
}

type ProfileAPISignData struct {
	SignatureFormat    SignatureFormat
	SignatureAlgorithm map[c10y.Algorithm]AlgorithmEntry
}

// SignatureFormat is the profile default used when a request omits signatureFormat.
type SignatureFormat string

const (
	SignatureFormatRAW SignatureFormat = "RAW"
	SignatureFormatDER SignatureFormat = "DER"
	SignatureFormatPEM SignatureFormat = "PEM"
	SignatureFormatCMS SignatureFormat = "CMS"
)

type ProfileAPIEncryptData struct {
	EncryptAlg c10y.Algorithm
	KeySize    int
}

// AlgorithmEntry bounds a key family and configures its signature hash, when required.
type AlgorithmEntry struct {
	MinKeySize int
	MaxKeySize int
	HashAlg    c10y.Algorithm
}

type ProfileAPISignCertificate struct {
	SignatureAlgorithm   map[c10y.Algorithm]AlgorithmEntry
	SubjectPublicKeyInfo map[c10y.Algorithm]AlgorithmEntry
	SKIHashAlg           c10y.Algorithm
	Validity             ProfileAPISignCertificateValidity
	KeyUsage             []x509.KeyUsage
	ExtendedKeyUsage     []x509.ExtKeyUsage
	BasicConstraints     ProfileAPISignCertificateBasicConstraints
}

type ProfileAPISignCertificateValidity struct {
	NotBeforeOffset time.Duration
	NotAfterOffset  time.Duration
}

type ProfileAPISignCertificateBasicConstraints struct {
	CA                bool
	PathLenConstraint int
}

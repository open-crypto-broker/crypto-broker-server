package profile

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
)

// rawProfilesConfig represents the top-level YAML configuration.
// Settings, including KMS, are shared by all profiles.
type rawProfilesConfig struct {
	Settings rawProfileSettings `yaml:"Settings"`
	Profiles []rawProfile       `yaml:"Profiles"`
}

// rawProfile is used to parse a profile and convert it into an exported Profile.
type rawProfile struct {
	Name string        `yaml:"Name"`
	API  rawProfileAPI `yaml:"API"`
}

type rawProfileSettings struct {
	CryptoLibrary string        `yaml:"CryptoLibrary"`
	KMS           rawProfileKMS `yaml:"KMS"`
}

type rawProfileKMS struct {
	Enabled bool   `yaml:"Enabled"`
	Client  string `yaml:"Client"`
	Config  string `yaml:"Config"`
	Cache   bool   `yaml:"Cache"`
}

type rawProfileAPI struct {
	SignCertificate rawProfileAPISignCertificate `yaml:"SignCertificate"`
	HashData        rawProfileAPIHashData        `yaml:"HashData"`
	SignData        rawProfileAPISignData        `yaml:"SignData"`
	EncryptData     rawProfileAPIEncryptData     `yaml:"EncryptData"`
}

type rawProfileAPIHashData struct {
	HashAlg        string `yaml:"HashAlg"`
	MinOutputBytes *int   `yaml:"MinOutputBytes"`
	MaxOutputBytes *int   `yaml:"MaxOutputBytes"`
}

type rawProfileAPISignData struct {
	SigningMode     string                                     `yaml:"SigningMode"`
	SignAlg         string                                     `yaml:"SignAlg"`
	HashAlg         string                                     `yaml:"HashAlg"`
	SignatureFormat string                                     `yaml:"SignatureFormat"`
	KeyConstraints  map[string]rawProfileAPISignDataConstraint `yaml:"KeyConstraints"`
}

type rawProfileAPISignDataConstraint struct {
	MinKeySize int `yaml:"MinKeySize"`
	MaxKeySize int `yaml:"MaxKeySize"`
}

type rawProfileAPIEncryptData struct {
	EncryptAlg string `yaml:"EncryptAlg"`
	KeySize    int    `yaml:"KeySize"`
}

type rawProfileAPISignCertificate struct {
	SigningMode      string                                       `yaml:"SigningMode"`
	SignAlg          string                                       `yaml:"SignAlg"`
	HashAlg          string                                       `yaml:"HashAlg"`
	SKIHashAlg       string                                       `yaml:"SKIHashAlg"`
	Validity         rawProfileAPISignCertificateValidity         `yaml:"Validity"`
	KeyConstraints   rawProfileAPISignCertificateKeyConstraints   `yaml:"KeyConstraints"`
	KeyUsage         []string                                     `yaml:"KeyUsage"`
	ExtendedKeyUsage []string                                     `yaml:"ExtendedKeyUsage"`
	BasicConstraints rawProfileAPISignCertificateBasicConstraints `yaml:"BasicConstraints"`
}

type rawProfileAPISignCertificateValidity struct {
	NotBeforeOffset string `yaml:"ValidNotBeforeOffset"`
	NotAfterOffset  string `yaml:"ValidNotAfterOffset"`
}

type rawProfileAPISignCertificateKeyConstraints struct {
	Subject map[string]rawProfileAPISignCertificateKeyConstraintsLimits `yaml:"Subject"`
	Issuer  map[string]rawProfileAPISignCertificateKeyConstraintsLimits `yaml:"Issuer"`
}
type rawProfileAPISignCertificateKeyConstraintsLimits struct {
	MinKeySize int `yaml:"MinKeySize"`
	MaxKeySize int `yaml:"MaxKeySize"`
}

type rawProfileAPISignCertificateBasicConstraints struct {
	CA                bool `yaml:"CA"`
	PathLenConstraint *int `yaml:"PathLenConstraint,omitempty"` // Optional, only set if CA is true
}

// mapToProfile returns Profile struct out of rawProfile or non-nil error if any
func (p rawProfile) mapToProfile() (Profile, error) {
	if err := p.validate(); err != nil {
		return Profile{}, fmt.Errorf("raw profile is invalid, err: %w", err)
	}

	api := ProfileAPI{}
	if !reflect.DeepEqual(p.API.HashData, rawProfileAPIHashData{}) {
		api.HashData = p.API.HashData.configuration()
	}

	if !reflect.DeepEqual(p.API.SignData, rawProfileAPISignData{}) {
		keyConstraints := make(map[c10y.Algorithm]c10y.BitSizeConstraints, len(p.API.SignData.KeyConstraints))
		for algorithm, constraints := range p.API.SignData.KeyConstraints {
			keyConstraints[c10y.NewAlgorithm(algorithm)] = c10y.BitSizeConstraints{
				MinKeySize: constraints.MinKeySize,
				MaxKeySize: constraints.MaxKeySize,
			}
		}
		api.SignData = ProfileAPISignData{
			SigningMode:     SigningMode(strings.ToLower(p.API.SignData.SigningMode)),
			SignAlg:         c10y.NewAlgorithm(p.API.SignData.SignAlg),
			HashAlg:         c10y.NewAlgorithm(p.API.SignData.HashAlg),
			SignatureFormat: SignatureFormat(strings.ToUpper(p.API.SignData.SignatureFormat)),
			KeyConstraints:  keyConstraints,
		}
	}

	if !reflect.DeepEqual(p.API.EncryptData, rawProfileAPIEncryptData{}) {
		api.EncryptData = ProfileAPIEncryptData{
			EncryptAlg: c10y.NewAlgorithm(p.API.EncryptData.EncryptAlg),
			KeySize:    p.API.EncryptData.KeySize,
		}
	}

	if !reflect.DeepEqual(p.API.SignCertificate, rawProfileAPISignCertificate{}) {
		// Validity parsing
		notBeforeOffset, err := time.ParseDuration(p.API.SignCertificate.Validity.NotBeforeOffset)
		if err != nil {
			return Profile{}, fmt.Errorf("could not convert not before offset to %T, err: %w", time.Duration(1), err)
		}

		notAfterOffset, err := time.ParseDuration(p.API.SignCertificate.Validity.NotAfterOffset)
		if err != nil {
			return Profile{}, fmt.Errorf("could not convert not after offset to %T, err: %w", time.Duration(1), err)
		}
		// Key constraints
		subjectContraints := make(map[c10y.Algorithm]c10y.BitSizeConstraints, len(p.API.SignCertificate.KeyConstraints.Subject))
		for alg, kc := range p.API.SignCertificate.KeyConstraints.Subject {
			subjectContraints[c10y.NewAlgorithm(alg)] = c10y.BitSizeConstraints{
				MinKeySize: kc.MinKeySize,
				MaxKeySize: kc.MaxKeySize,
			}
		}
		issuerContraints := make(map[c10y.Algorithm]c10y.BitSizeConstraints, len(p.API.SignCertificate.KeyConstraints.Issuer))
		for alg, kc := range p.API.SignCertificate.KeyConstraints.Issuer {
			issuerContraints[c10y.NewAlgorithm(alg)] = c10y.BitSizeConstraints{
				MinKeySize: kc.MinKeySize,
				MaxKeySize: kc.MaxKeySize,
			}
		}
		// Key usage
		ckus := []x509.KeyUsage{}
		for _, cku := range p.API.SignCertificate.KeyUsage {
			var parsedKeyUsage x509.KeyUsage
			parsedKeyUsage, err = c10y.MapStringToKeyUsage(cku)
			if err != nil {
				return Profile{}, fmt.Errorf("could not map critical key usage string into its golang representation, err: %w", err)
			}

			ckus = append(ckus, parsedKeyUsage)
		}
		// Extended key usage
		ekus := []x509.ExtKeyUsage{}
		for _, eku := range p.API.SignCertificate.ExtendedKeyUsage {
			var ku x509.ExtKeyUsage
			ku, err = c10y.MapExtKeyUsage(eku)
			if err != nil {
				return Profile{}, fmt.Errorf("could not map extended key usage into its golang representation, err: %w", err)
			}

			ekus = append(ekus, ku)
		}

		signAlg, hashAlg := c10y.NewAlgorithm(p.API.SignCertificate.SignAlg), c10y.NewAlgorithm(p.API.SignCertificate.HashAlg)
		skiHashAlg := c10y.NewAlgorithm(p.API.SignCertificate.SKIHashAlg)
		if p.API.SignCertificate.SKIHashAlg == "" {
			skiHashAlg = c10y.SHA_1
			slog.Warn("SKIHashAlg is not set; defaulting to deprecated sha-1, set an explicit value", "profile", p.Name)
		}
		signatureAlgorithm, err := c10y.ComposeSignatureAlgorithm(signAlg, hashAlg)
		if err != nil {
			return Profile{}, fmt.Errorf("problem with signature algorithm, err: %w", err)
		}

		pathLenConstraint := -1 // Default value, equivalent to unset in the certificate
		if p.API.SignCertificate.BasicConstraints.PathLenConstraint != nil {
			pathLenConstraint = *p.API.SignCertificate.BasicConstraints.PathLenConstraint
		}

		signingMode := SigningMode(strings.ToLower(p.API.SignCertificate.SigningMode))
		if signingMode == "" {
			signingMode = SigningModeLegacy
		}

		api.SignCertificate = ProfileAPISignCertificate{
			SigningMode:        signingMode,
			SignAlg:            signAlg,
			HashAlg:            hashAlg,
			SKIHashAlg:         skiHashAlg,
			SignatureAlgorithm: signatureAlgorithm,
			Validity: ProfileAPISignCertificateValidity{
				NotBeforeOffset: notBeforeOffset,
				NotAfterOffset:  notAfterOffset,
			},
			KeyConstraints: ProfileAPISignCertificateKeyConstraints{
				Subject: subjectContraints,
				Issuer:  issuerContraints,
			},
			KeyUsage:         ckus,
			ExtendedKeyUsage: ekus,
			BasicConstraints: ProfileAPISignCertificateBasicConstraints{
				CA:                p.API.SignCertificate.BasicConstraints.CA,
				PathLenConstraint: pathLenConstraint,
			},
		}
	}

	return Profile{
		Name: p.Name,
		API:  api,
	}, nil
}

func (p rawProfile) validate() error {
	return errors.Join(ValidateName(p.Name), p.API.validate())
}

func (settings rawProfileSettings) validate() error {
	if !slices.Contains(c10y.SupportedCryptographicLibraries, strings.ToLower(settings.CryptoLibrary)) {
		return fmt.Errorf("unknown cryptographic library: %s, available values: %v",
			settings.CryptoLibrary, c10y.SupportedCryptographicLibraries)
	}

	if settings.KMS.Enabled && (settings.KMS.Client == "" || settings.KMS.Config == "") {
		return errors.New("enabled KMS requires both client and config")
	}

	return nil
}

func (settings rawProfileSettings) configuration() SettingsConfiguration {
	return SettingsConfiguration{CryptoLibrary: strings.ToLower(settings.CryptoLibrary)}
}

func (api rawProfileAPI) validate() error {
	if reflect.DeepEqual(api.SignData, rawProfileAPISignData{}) && reflect.DeepEqual(api.HashData, rawProfileAPIHashData{}) && reflect.DeepEqual(api.SignCertificate, rawProfileAPISignCertificate{}) && reflect.DeepEqual(api.EncryptData, rawProfileAPIEncryptData{}) {
		return errors.New("profile should contain at least one API")
	}

	var err error
	if !reflect.DeepEqual(api.SignData, rawProfileAPISignData{}) {
		err = errors.Join(err, api.SignData.validate())
	}

	if !reflect.DeepEqual(api.HashData, rawProfileAPIHashData{}) {
		err = errors.Join(err, api.HashData.validate())
	}

	if !reflect.DeepEqual(api.SignCertificate, rawProfileAPISignCertificate{}) {
		err = errors.Join(err, api.SignCertificate.validate())
	}

	if !reflect.DeepEqual(api.EncryptData, rawProfileAPIEncryptData{}) {
		err = errors.Join(err, api.EncryptData.validate())
	}

	return err
}

func (api rawProfileAPISignData) validate() error {
	mode := SigningMode(strings.ToLower(api.SigningMode))
	if mode != SigningModeLegacy && mode != SigningModeHybrid && mode != SigningModePostQuantum {
		return fmt.Errorf("unsupported signing mode: %q, available values: [%s %s %s]", api.SigningMode, SigningModeLegacy, SigningModeHybrid, SigningModePostQuantum)
	}
	if mode == SigningModeHybrid {
		return fmt.Errorf("signing mode %q is not supported by the configured cryptographic engine", mode)
	}

	format := SignatureFormat(strings.ToUpper(api.SignatureFormat))
	if format != SignatureFormatRAW && format != SignatureFormatDER && format != SignatureFormatPEM && format != SignatureFormatCMS {
		return fmt.Errorf("unsupported signature format: %q, available values: [%s %s %s %s]", api.SignatureFormat, SignatureFormatRAW, SignatureFormatDER, SignatureFormatPEM, SignatureFormatCMS)
	}
	if format == SignatureFormatCMS {
		return fmt.Errorf("signature format %q is not supported by the configured cryptographic engine", format)
	}

	signAlg := c10y.NewAlgorithm(api.SignAlg)
	if mode == SigningModeLegacy && !signAlg.IsSupported(c10y.SignDataSigning) {
		return fmt.Errorf("unsupported signing algorithm: %s, available algorithms: %v", signAlg, c10y.SignDataSigningAlgorithmsSupported)
	}
	if mode == SigningModePostQuantum && !slices.Contains(c10y.SignDataPostQuantumAlgorithmsSupported, signAlg) {
		return fmt.Errorf("unsupported post-quantum signing algorithm: %s, available algorithms: %v", signAlg, c10y.SignDataPostQuantumAlgorithmsSupported)
	}

	hashAlg := c10y.NewAlgorithm(api.HashAlg)
	if mode == SigningModeLegacy && !hashAlg.IsSupported(c10y.SignDataHashing) {
		return fmt.Errorf("unsupported signing hash algorithm: %s, available algorithms: %v", hashAlg, c10y.SignDataHashingAlgorithmsSupported)
	}

	var constraints rawProfileAPISignDataConstraint
	ok := false
	for algorithm, candidate := range api.KeyConstraints {
		if c10y.NewAlgorithm(algorithm) == signAlg {
			constraints = candidate
			ok = true
			break
		}
	}
	if !ok && mode == SigningModeLegacy {
		return fmt.Errorf("missing key constraints for signing algorithm %q", signAlg)
	}
	if ok && (constraints.MinKeySize <= 0 || constraints.MaxKeySize <= 0 || constraints.MinKeySize > constraints.MaxKeySize) {
		return fmt.Errorf("invalid key constraints for signing algorithm %q", signAlg)
	}

	return nil
}

func (dataHashing rawProfileAPIHashData) configuration() ProfileAPIHashData {
	configured := ProfileAPIHashData{HashAlg: c10y.NewAlgorithm(dataHashing.HashAlg)}
	configured.MinOutputBytes = configured.HashAlg.MinSHAKEOutputBytes()
	if dataHashing.MinOutputBytes != nil {
		configured.MinOutputBytes = *dataHashing.MinOutputBytes
	}
	configured.MaxOutputBytes = configured.MinOutputBytes
	if dataHashing.MaxOutputBytes != nil {
		configured.MaxOutputBytes = *dataHashing.MaxOutputBytes
	}
	return configured
}

func (dataHashing rawProfileAPIHashData) validate() error {
	alg := c10y.NewAlgorithm(dataHashing.HashAlg)
	if !alg.IsSupported(c10y.HashData) {
		return fmt.Errorf("unsupported algorithm: %s for operation %s, available algorithms: %v",
			alg, c10y.HashData, c10y.HashDataAlgorithmsSupported)
	}
	if !alg.IsSHAKE() {
		if dataHashing.MinOutputBytes != nil || dataHashing.MaxOutputBytes != nil {
			return fmt.Errorf("MinOutputBytes and MaxOutputBytes are only allowed for SHAKE, not %s", alg)
		}
		return nil
	}

	configured := dataHashing.configuration()
	minimum := alg.MinSHAKEOutputBytes()
	if configured.MinOutputBytes < minimum {
		return fmt.Errorf("%s MinOutputBytes %d is below %d bytes required for %d-bit collision security",
			alg, configured.MinOutputBytes, minimum, minimum*4)
	}
	if configured.MaxOutputBytes > c10y.MaxSHAKEOutputBytes {
		return fmt.Errorf("%s MaxOutputBytes %d exceeds the server limit of %d bytes", alg, configured.MaxOutputBytes, c10y.MaxSHAKEOutputBytes)
	}
	if configured.MinOutputBytes > configured.MaxOutputBytes {
		return fmt.Errorf("%s MinOutputBytes %d exceeds MaxOutputBytes %d", alg, configured.MinOutputBytes, configured.MaxOutputBytes)
	}
	return nil
}

func (encryption rawProfileAPIEncryptData) validate() error {
	alg := c10y.NewAlgorithm(encryption.EncryptAlg)
	if !alg.IsSupported(c10y.EncryptDataEncryption) {
		return fmt.Errorf("unsupported algorithm: %s for operation %s, available algorithms: %v",
			alg, c10y.EncryptDataEncryption, c10y.EncryptDataEncryptionAlgorithmsSupported)
	}

	if !slices.Contains([]int{128, 192, 256}, encryption.KeySize) {
		return fmt.Errorf("unsupported AES-GCM key size: %d, available key sizes: [128 192 256]", encryption.KeySize)
	}

	return nil
}

func (certGeneration rawProfileAPISignCertificate) validate() error {
	var err error

	// Check correctness of algorithms
	signAlg, hashAlg := c10y.NewAlgorithm(certGeneration.SignAlg), c10y.NewAlgorithm(certGeneration.HashAlg)
	postQuantum := slices.Contains(c10y.SignDataPostQuantumAlgorithmsSupported, signAlg)
	switch SigningMode(strings.ToLower(certGeneration.SigningMode)) {
	case "", SigningModeLegacy:
		if postQuantum {
			err = errors.Join(err, errors.New("ML-DSA certificate signing requires SigningMode: post-quantum"))
		}
	case SigningModePostQuantum:
		if !postQuantum {
			err = errors.Join(err, errors.New("post-quantum certificate signing requires an ML-DSA algorithm"))
		}
	default:
		err = errors.Join(err, fmt.Errorf("unsupported certificate signing mode %q", certGeneration.SigningMode))
	}
	if _, errSignAlg := c10y.ComposeSignatureAlgorithm(signAlg, hashAlg); errSignAlg != nil {
		err = errors.Join(err, errSignAlg)
	}
	if certGeneration.SKIHashAlg != "" {
		skiHashAlg := c10y.NewAlgorithm(certGeneration.SKIHashAlg)
		if !skiHashAlg.IsSupported(c10y.SignCertificateSKIHashing) {
			err = errors.Join(err, fmt.Errorf("unsupported SKI hash algorithm: %s, available algorithms: %v", skiHashAlg, c10y.SignCertificateSKIHashingAlgorithmsSupported))
		}
	}

	// Check key Usage
	for _, cku := range certGeneration.KeyUsage {
		if !slices.Contains(c10y.SupportedKeyUsages, cku) {
			err = errors.Join(err, fmt.Errorf("%s is not supported key usage", cku))
		}
	}
	// Check extended Key Usage
	for _, eku := range certGeneration.ExtendedKeyUsage {
		if !slices.Contains(c10y.SupportedExtKeyUsages, eku) {
			err = errors.Join(err, fmt.Errorf("%s is not supported extended key usage", eku))
		}
	}

	return errors.Join(err,
		certGeneration.Validity.validate(),
		certGeneration.KeyConstraints.validate(),
		certGeneration.BasicConstraints.validate())
}

func (validity rawProfileAPISignCertificateValidity) validate() error {
	after, err := time.ParseDuration(validity.NotAfterOffset)
	if err != nil {
		return fmt.Errorf("could not parse NotAfterOffset as %T, err: %w", time.Duration(1), err)
	}

	before, err := time.ParseDuration(validity.NotBeforeOffset)
	if err != nil {
		return fmt.Errorf("could not parse NotBeforeOffset as %T, err: %w", time.Duration(1), err)
	}

	if after-before < 0 {
		return fmt.Errorf("AfterOffset (%s) is earlier in time than BeforeOffset (%s)", after, before)
	}

	return nil
}

func (keyConstraints rawProfileAPISignCertificateKeyConstraints) validate() error {
	var err error

	for _, limits := range keyConstraints.Subject {
		if limits.MinKeySize < 0 {
			err = errors.Join(err, errors.New("minKeySize in Subject is negative"))
		}
		if limits.MaxKeySize < 0 {
			err = errors.Join(err, errors.New("maxKeySize in Subject is negative"))
		}
		if limits.MaxKeySize != 0 && limits.MinKeySize > limits.MaxKeySize {
			err = errors.Join(err, errors.New("minKeySize in Subject exceeds maxKeySize"))
		}
	}

	for _, limits := range keyConstraints.Issuer {
		if limits.MinKeySize < 0 {
			err = errors.Join(err, errors.New("minKeySize in Issuer is negative"))
		}
		if limits.MaxKeySize < 0 {
			err = errors.Join(err, errors.New("maxKeySize in Issuer is negative"))
		}
		if limits.MaxKeySize != 0 && limits.MinKeySize > limits.MaxKeySize {
			err = errors.Join(err, errors.New("minKeySize in Issuer exceeds maxKeySize"))
		}
	}

	return err
}

func (basicConstraint rawProfileAPISignCertificateBasicConstraints) validate() error {
	if !basicConstraint.CA && basicConstraint.PathLenConstraint != nil {
		return fmt.Errorf("PathLenConstraint is set to %d but the CA field is false, which is not allowed.\nPlease delete the PathLenConstraint or set CA to true", *basicConstraint.PathLenConstraint)
	}
	return nil
}

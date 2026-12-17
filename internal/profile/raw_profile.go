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
	SignatureFormat    string                              `yaml:"SignatureFormat"`
	SignatureAlgorithm map[string]rawProfileAlgorithmEntry `yaml:"SignatureAlgorithm"`

	LegacySigningMode *string                                     `yaml:"SigningMode"`
	LegacySignAlg     *string                                     `yaml:"SignAlg"`
	LegacyHashAlg     *string                                     `yaml:"HashAlg"`
	LegacyConstraints *map[string]rawProfileAPISignDataConstraint `yaml:"KeyConstraints"`
}

type rawProfileAPISignDataConstraint struct {
	MinKeySize int `yaml:"MinKeySize"`
	MaxKeySize int `yaml:"MaxKeySize"`
}

type rawProfileAlgorithmEntry struct {
	MinKeySize int    `yaml:"MinKeySize"`
	MaxKeySize int    `yaml:"MaxKeySize"`
	HashAlg    string `yaml:"HashAlg"`
}

type rawProfileAPIEncryptData struct {
	EncryptAlg string `yaml:"EncryptAlg"`
	KeySize    int    `yaml:"KeySize"`
}

type rawProfileAPISignCertificate struct {
	SignatureAlgorithm   map[string]rawProfileAlgorithmEntry          `yaml:"SignatureAlgorithm"`
	SubjectPublicKeyInfo map[string]rawProfileAlgorithmEntry          `yaml:"SubjectPublicKeyInfo"`
	SKIHashAlg           string                                       `yaml:"SKIHashAlg"`
	Validity             rawProfileAPISignCertificateValidity         `yaml:"Validity"`
	KeyUsage             []string                                     `yaml:"KeyUsage"`
	ExtendedKeyUsage     []string                                     `yaml:"ExtendedKeyUsage"`
	BasicConstraints     rawProfileAPISignCertificateBasicConstraints `yaml:"BasicConstraints"`

	LegacySigningMode *string                                     `yaml:"SigningMode"`
	LegacySignAlg     *string                                     `yaml:"SignAlg"`
	LegacyHashAlg     *string                                     `yaml:"HashAlg"`
	LegacyConstraints *rawProfileAPISignCertificateKeyConstraints `yaml:"KeyConstraints"`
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
		signatureAlgorithms, err := mapAlgorithmEntries(p.API.SignData.SignatureAlgorithm)
		if err != nil {
			return Profile{}, fmt.Errorf("invalid SignData SignatureAlgorithm: %w", err)
		}
		api.SignData = ProfileAPISignData{
			SignatureFormat:    SignatureFormat(strings.ToUpper(p.API.SignData.SignatureFormat)),
			SignatureAlgorithm: signatureAlgorithms,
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
		signatureAlgorithms, err := mapAlgorithmEntries(p.API.SignCertificate.SignatureAlgorithm)
		if err != nil {
			return Profile{}, fmt.Errorf("invalid SignCertificate SignatureAlgorithm: %w", err)
		}

		subjectPublicKeyInfo, err := mapAlgorithmEntries(p.API.SignCertificate.SubjectPublicKeyInfo)
		if err != nil {
			return Profile{}, fmt.Errorf("invalid SignCertificate SubjectPublicKeyInfo: %w", err)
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

		skiHashAlg := c10y.NewAlgorithm(p.API.SignCertificate.SKIHashAlg)
		if p.API.SignCertificate.SKIHashAlg == "" {
			skiHashAlg = c10y.SHA_1
			slog.Warn("SKIHashAlg is not set; defaulting to deprecated sha-1, set an explicit value", "profile", p.Name)
		}

		pathLenConstraint := -1 // Default value, equivalent to unset in the certificate
		if p.API.SignCertificate.BasicConstraints.PathLenConstraint != nil {
			pathLenConstraint = *p.API.SignCertificate.BasicConstraints.PathLenConstraint
		}

		api.SignCertificate = ProfileAPISignCertificate{
			SignatureAlgorithm:   signatureAlgorithms,
			SubjectPublicKeyInfo: subjectPublicKeyInfo,
			SKIHashAlg:           skiHashAlg,
			Validity: ProfileAPISignCertificateValidity{
				NotBeforeOffset: notBeforeOffset,
				NotAfterOffset:  notAfterOffset,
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
	if api.LegacySigningMode != nil || api.LegacySignAlg != nil || api.LegacyHashAlg != nil || api.LegacyConstraints != nil {
		return errors.New("SignData uses removed fields; configure SignatureAlgorithm entries instead")
	}

	format := SignatureFormat(strings.ToUpper(api.SignatureFormat))
	if format != SignatureFormatRAW && format != SignatureFormatDER && format != SignatureFormatPEM && format != SignatureFormatCMS {
		return fmt.Errorf("unsupported signature format: %q, available values: [%s %s %s %s]", api.SignatureFormat, SignatureFormatRAW, SignatureFormatDER, SignatureFormatPEM, SignatureFormatCMS)
	}
	if format == SignatureFormatCMS {
		return fmt.Errorf("signature format %q is not supported by the configured cryptographic engine", format)
	}

	return validateAlgorithmEntries("SignData.SignatureAlgorithm", api.SignatureAlgorithm, true)
}

func mapAlgorithmEntries(entries map[string]rawProfileAlgorithmEntry) (map[c10y.Algorithm]AlgorithmEntry, error) {
	mapped := make(map[c10y.Algorithm]AlgorithmEntry, len(entries))
	for name, entry := range entries {
		algorithm := c10y.NewAlgorithm(name)
		if _, exists := mapped[algorithm]; exists {
			return nil, fmt.Errorf("duplicate algorithm key %q", name)
		}

		mapped[algorithm] = AlgorithmEntry{
			MinKeySize: entry.MinKeySize,
			MaxKeySize: entry.MaxKeySize,
			HashAlg:    c10y.NewAlgorithm(entry.HashAlg),
		}
	}

	return mapped, nil
}

func validateAlgorithmEntries(field string, entries map[string]rawProfileAlgorithmEntry, signatureAlgorithm bool) error {
	if len(entries) == 0 {
		return fmt.Errorf("%s must contain at least one algorithm entry", field)
	}

	var err error
	seen := make(map[c10y.Algorithm]struct{}, len(entries))
	for name, entry := range entries {
		algorithm := c10y.NewAlgorithm(name)
		if _, ok := seen[algorithm]; ok {
			err = errors.Join(err, fmt.Errorf("%s has duplicate algorithm key %q", field, name))
			continue
		}
		seen[algorithm] = struct{}{}

		if algorithm != c10y.RSA && algorithm != c10y.ECDSA && algorithm != c10y.MLDSA {
			err = errors.Join(err, fmt.Errorf("%s has unsupported algorithm key %q; supported keys are [RSA ECDSA ML-DSA]", field, name))
			continue
		}

		switch {
		case !signatureAlgorithm:
			if entry.HashAlg != "" {
				err = errors.Join(err, fmt.Errorf("%s.%s must not set HashAlg", field, name))
			}
		case algorithm == c10y.MLDSA:
			if entry.HashAlg != "" {
				err = errors.Join(err, fmt.Errorf("%s.%s must not set HashAlg", field, name))
			}
		default:
			hash := c10y.NewAlgorithm(entry.HashAlg)
			if !hash.IsSupported(c10y.SignDataHashing) {
				err = errors.Join(err, fmt.Errorf("%s.%s requires a supported HashAlg, available algorithms: %v", field, name, c10y.SignDataHashingAlgorithmsSupported))
			}
		}

		if rangeErr := validateKeySizeRange(algorithm, entry.MinKeySize, entry.MaxKeySize); rangeErr != nil {
			err = errors.Join(err, fmt.Errorf("%s.%s: %w", field, name, rangeErr))
		}
	}

	return err
}

func validateKeySizeRange(algorithm c10y.Algorithm, minKeySize, maxKeySize int) error {
	if minKeySize <= 0 || maxKeySize <= 0 {
		return errors.New("MinKeySize and MaxKeySize must be positive")
	}
	if minKeySize > maxKeySize {
		return fmt.Errorf("MinKeySize %d exceeds MaxKeySize %d", minKeySize, maxKeySize)
	}

	var supportedSizes []int
	switch algorithm {
	case c10y.RSA:
		if minKeySize < 2048 {
			return fmt.Errorf("RSA MinKeySize %d is below the supported minimum of 2048 bits", minKeySize)
		}
		return nil
	case c10y.ECDSA:
		supportedSizes = []int{256, 384, 521}
	case c10y.MLDSA:
		supportedSizes = []int{44, 65, 87}
	default:
		return fmt.Errorf("unsupported algorithm %q", algorithm)
	}

	if !slices.Contains(supportedSizes, minKeySize) || !slices.Contains(supportedSizes, maxKeySize) {
		return fmt.Errorf("MinKeySize and MaxKeySize must be supported %s sizes", strings.ToUpper(string(algorithm)))
	}
	for _, size := range supportedSizes {
		if size >= minKeySize && size <= maxKeySize {
			return nil
		}
	}

	if minKeySize == maxKeySize && slices.Contains(supportedSizes, minKeySize) {
		return nil
	}

	return fmt.Errorf("range %d to %d cannot match a supported %s key size", minKeySize, maxKeySize, algorithm)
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

	if certGeneration.LegacySigningMode != nil || certGeneration.LegacySignAlg != nil || certGeneration.LegacyHashAlg != nil || certGeneration.LegacyConstraints != nil {
		err = errors.Join(err, errors.New("SignCertificate uses removed fields; configure SignatureAlgorithm and SubjectPublicKeyInfo instead"))
	}

	err = errors.Join(err,
		validateAlgorithmEntries("SignCertificate.SignatureAlgorithm", certGeneration.SignatureAlgorithm, true),
		validateAlgorithmEntries("SignCertificate.SubjectPublicKeyInfo", certGeneration.SubjectPublicKeyInfo, false))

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

func (basicConstraint rawProfileAPISignCertificateBasicConstraints) validate() error {
	if !basicConstraint.CA && basicConstraint.PathLenConstraint != nil {
		return fmt.Errorf("PathLenConstraint is set to %d but the CA field is false, which is not allowed.\nPlease delete the PathLenConstraint or set CA to true", *basicConstraint.PathLenConstraint)
	}
	return nil
}

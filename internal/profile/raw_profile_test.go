package profile

import (
	"crypto/x509"
	"reflect"
	"strings"
	"testing"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
)

func TestMLDSACertificateProfiles(t *testing.T) {
	for _, algorithm := range []c10y.Algorithm{c10y.MLDSA44, c10y.MLDSA65, c10y.MLDSA87} {
		t.Run(string(algorithm), func(t *testing.T) {
			certificate := rawProfileAPISignCertificate{
				SigningMode: "POST-QUANTUM", SignAlg: strings.ToUpper(string(algorithm)), SKIHashAlg: "sha-256",
				Validity: rawProfileAPISignCertificateValidity{NotBeforeOffset: "-1h", NotAfterOffset: "24h"},
				KeyConstraints: rawProfileAPISignCertificateKeyConstraints{
					Subject: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{string(algorithm): {}},
					Issuer:  map[string]rawProfileAPISignCertificateKeyConstraintsLimits{string(algorithm): {}},
				},
			}

			mapped, err := (rawProfile{Name: "MLDSA", API: rawProfileAPI{SignCertificate: certificate}}).mapToProfile()
			if err != nil {
				t.Fatal(err)
			}

			if mapped.API.SignCertificate.SigningMode != SigningModePostQuantum || mapped.API.SignCertificate.SignAlg != algorithm {
				t.Fatalf("unexpected mapped certificate profile: %+v", mapped.API.SignCertificate)
			}

			for _, mode := range []string{"", "legacy", "hybrid", "unknown"} {
				invalid := certificate
				invalid.SigningMode = mode
				if err = invalid.validate(); err == nil {
					t.Fatalf("expected signing mode %q to be rejected", mode)
				}
			}
			for _, hash := range []string{"sha-256", "sha-384", "sha-512"} {
				invalid := certificate
				invalid.HashAlg = hash
				if err = invalid.validate(); err == nil {
					t.Fatalf("expected HashAlg %q to be rejected", hash)
				}
			}

			certificate.SignAlg = "rsa"
			certificate.HashAlg = "sha-256"
			if err = certificate.validate(); err == nil {
				t.Fatal("expected traditional signing algorithm in post-quantum mode to be rejected")
			}

			certificate.SigningMode = ""
			mapped, err = (rawProfile{Name: "Legacy", API: rawProfileAPI{SignCertificate: certificate}}).mapToProfile()
			if err != nil || mapped.API.SignCertificate.SigningMode != SigningModeLegacy {
				t.Fatalf("legacy profile compatibility: profile=%+v, err=%v", mapped, err)
			}
		})
	}
}

func TestMLDSACertificateKeyBounds(t *testing.T) {
	for _, limits := range []struct {
		bounds  rawProfileAPISignCertificateKeyConstraintsLimits
		wantErr bool
	}{
		{rawProfileAPISignCertificateKeyConstraintsLimits{}, false},
		{rawProfileAPISignCertificateKeyConstraintsLimits{MinKeySize: 15616}, false},
		{rawProfileAPISignCertificateKeyConstraintsLimits{MaxKeySize: 15616}, false},
		{rawProfileAPISignCertificateKeyConstraintsLimits{MinKeySize: 15616, MaxKeySize: 15616}, false},
		{rawProfileAPISignCertificateKeyConstraintsLimits{MinKeySize: 15617, MaxKeySize: 15616}, true},
	} {
		for _, constraints := range []rawProfileAPISignCertificateKeyConstraints{
			{Subject: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{"ml-dsa-65": limits.bounds}},
			{Issuer: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{"ml-dsa-65": limits.bounds}},
		} {
			if err := constraints.validate(); (err != nil) != limits.wantErr {
				t.Fatalf("validate(%+v) error = %v, wantErr %v", constraints, err, limits.wantErr)
			}
		}
	}
}

func TestRawProfileSettings_validate(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileSettings
		wantErr bool
	}{
		{
			name: "validates known crypto library (case-insensitive)",
			in: rawProfileSettings{
				CryptoLibrary: "NATIVE",
			},
			wantErr: false,
		},
		{
			name: "rejects unknown crypto library",
			in: rawProfileSettings{
				CryptoLibrary: "unknown",
			},
			wantErr: true,
		},
		{
			name: "accepts disabled configured KMS",
			in: rawProfileSettings{
				CryptoLibrary: "native",
				KMS:           rawProfileKMS{Enabled: false, Client: "openbao", Config: "openbao.yaml"},
			},
		},
		{
			name: "accepts enabled configured KMS",
			in: rawProfileSettings{
				CryptoLibrary: "native",
				KMS:           rawProfileKMS{Enabled: true, Client: "openbao", Config: "openbao.yaml"},
			},
		},
		{
			name:    "rejects enabled KMS without client and config",
			in:      rawProfileSettings{CryptoLibrary: "native", KMS: rawProfileKMS{Enabled: true}},
			wantErr: true,
		},
		{
			name: "accepts incomplete KMS configuration when disabled",
			in: rawProfileSettings{
				CryptoLibrary: "native",
				KMS:           rawProfileKMS{Client: "openbao"},
			},
		},
		{
			name:    "rejects enabled KMS without config",
			in:      rawProfileSettings{CryptoLibrary: "native", KMS: rawProfileKMS{Enabled: true, Client: "openbao"}},
			wantErr: true,
		},
		{
			name:    "rejects enabled KMS without client",
			in:      rawProfileSettings{CryptoLibrary: "native", KMS: rawProfileKMS{Enabled: true, Config: "openbao.yaml"}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()

			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfileAPI_validate_requiresAtLeastOneAPI(t *testing.T) {
	err := (rawProfileAPI{}).validate()
	if err == nil {
		t.Fatalf("expected error")
	}
}

func TestRawProfileAPIHashData_validate(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileAPIHashData
		wantErr bool
	}{
		{
			name: "accepts supported algorithm (case-insensitive)",
			in: rawProfileAPIHashData{
				HashAlg: "SHA3-512",
			},
			wantErr: false,
		},
		{
			name: "rejects unsupported algorithm",
			in: rawProfileAPIHashData{
				HashAlg: "md5",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfileAPISignData_validate(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileAPISignData
		wantErr bool
	}{
		{name: "accepts legacy ECDSA with SHA-512", in: validRawSignDataProfile()},
		{name: "rejects unsupported signing algorithm", in: rawProfileAPISignData{SigningMode: "legacy", SignAlg: "ed25519", HashAlg: "sha-512", SignatureFormat: "RAW", KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ed25519": {MinKeySize: 256, MaxKeySize: 256}}}, wantErr: true},
		{name: "rejects unsupported digest algorithm", in: rawProfileAPISignData{SigningMode: "legacy", SignAlg: "ecdsa", HashAlg: "sha3-512", SignatureFormat: "RAW", KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ecdsa": {MinKeySize: 384, MaxKeySize: 521}}}, wantErr: true},
		{name: "rejects hybrid mode without provider", in: rawProfileAPISignData{SigningMode: "hybrid", SignAlg: "ecdsa", HashAlg: "sha-512", SignatureFormat: "RAW", KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ecdsa": {MinKeySize: 384, MaxKeySize: 521}}}, wantErr: true},
		{name: "accepts ML-DSA-65 post quantum mode", in: rawProfileAPISignData{SigningMode: "post-quantum", SignAlg: "ml-dsa-65", SignatureFormat: "RAW"}},
		{name: "accepts DER format", in: rawProfileAPISignData{SigningMode: "legacy", SignAlg: "ecdsa", HashAlg: "sha-512", SignatureFormat: "DER", KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ecdsa": {MinKeySize: 384, MaxKeySize: 521}}}},
		{name: "accepts PEM format", in: rawProfileAPISignData{SigningMode: "legacy", SignAlg: "ecdsa", HashAlg: "sha-512", SignatureFormat: "PEM", KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ecdsa": {MinKeySize: 384, MaxKeySize: 521}}}},
		{name: "rejects unsupported CMS format", in: rawProfileAPISignData{SigningMode: "legacy", SignAlg: "ecdsa", HashAlg: "sha-512", SignatureFormat: "CMS", KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ecdsa": {MinKeySize: 384, MaxKeySize: 521}}}, wantErr: true},
		{name: "rejects missing constraints", in: rawProfileAPISignData{SigningMode: "legacy", SignAlg: "ecdsa", HashAlg: "sha-512", SignatureFormat: "RAW"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func validRawSignDataProfile() rawProfileAPISignData {
	return rawProfileAPISignData{
		SigningMode: "legacy", SignAlg: "ecdsa", HashAlg: "sha-512", SignatureFormat: "RAW",
		KeyConstraints: map[string]rawProfileAPISignDataConstraint{"ecdsa": {MinKeySize: 384, MaxKeySize: 521}},
	}
}

func TestRawProfileAPIEncryptData_validate(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileAPIEncryptData
		wantErr bool
	}{
		{
			name: "accepts AES-GCM with 128-bit key",
			in: rawProfileAPIEncryptData{
				EncryptAlg: "AES-GCM",
				KeySize:    128,
			},
		},
		{
			name: "accepts AES-GCM with 192-bit key",
			in: rawProfileAPIEncryptData{
				EncryptAlg: "aes-gcm",
				KeySize:    192,
			},
		},
		{
			name: "accepts AES-GCM with 256-bit key",
			in: rawProfileAPIEncryptData{
				EncryptAlg: "aes-gcm",
				KeySize:    256,
			},
		},
		{
			name: "rejects unsupported algorithm",
			in: rawProfileAPIEncryptData{
				EncryptAlg: "aes-cbc",
				KeySize:    128,
			},
			wantErr: true,
		},
		{
			name: "rejects unsupported key size",
			in: rawProfileAPIEncryptData{
				EncryptAlg: "aes-gcm",
				KeySize:    64,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfile_mapToProfile_mapsEncryptDataFields(t *testing.T) {
	rp := rawProfile{
		Name: "EncryptionProfile",
		API: rawProfileAPI{
			EncryptData: rawProfileAPIEncryptData{
				EncryptAlg: "AES-GCM",
				KeySize:    256,
			},
		},
	}

	got, err := rp.mapToProfile()
	if err != nil {
		t.Fatalf("mapToProfile() unexpected error: %v", err)
	}

	if got.API.EncryptData.EncryptAlg != c10y.AES_GCM {
		t.Fatalf("EncryptAlg = %q, want %q", got.API.EncryptData.EncryptAlg, c10y.AES_GCM)
	}
	if got.API.EncryptData.KeySize != 256 {
		t.Fatalf("KeySize = %d, want 256", got.API.EncryptData.KeySize)
	}
}

func TestRawProfileAPISignCertificateValidity_validate(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileAPISignCertificateValidity
		wantErr bool
	}{
		{
			name: "valid offsets",
			in: rawProfileAPISignCertificateValidity{
				NotBeforeOffset: "-1h",
				NotAfterOffset:  "24h",
			},
			wantErr: false,
		},
		{
			name: "rejects invalid duration string",
			in: rawProfileAPISignCertificateValidity{
				NotBeforeOffset: "abc",
				NotAfterOffset:  "1h",
			},
			wantErr: true,
		},
		{
			name: "rejects when after is earlier than before",
			in: rawProfileAPISignCertificateValidity{
				NotBeforeOffset: "2h",
				NotAfterOffset:  "1h",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfileAPISignCertificateBasicConstraints_validate(t *testing.T) {
	pathLen := 0
	err := (rawProfileAPISignCertificateBasicConstraints{
		CA:                false,
		PathLenConstraint: &pathLen,
	}).validate()
	if err == nil {
		t.Fatalf("expected error when PathLenConstraint is set but CA=false")
	}
}

func TestRawProfileAPISignCertificateKeyConstraints_validate_negativeSizes(t *testing.T) {
	err := (rawProfileAPISignCertificateKeyConstraints{
		Subject: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{
			"rsa": {MinKeySize: -1, MaxKeySize: 2048},
		},
	}).validate()
	if err == nil {
		t.Fatalf("expected error for negative minKeySize in Subject")
	}
}

func TestRawProfileAPISignCertificateKeyConstraints_validate_negativeSizesIssuer(t *testing.T) {
	err := (rawProfileAPISignCertificateKeyConstraints{
		Issuer: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{
			"ecdsa": {MinKeySize: 256, MaxKeySize: -1},
		},
	}).validate()
	if err == nil {
		t.Fatalf("expected error for negative maxKeySize in Issuer")
	}
}

func TestRawProfileAPISignCertificate_validate_rejectsUnsupportedUsageOrAlgorithms(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileAPISignCertificate
		wantErr bool
	}{
		{
			name: "rejects unsupported key usage",
			in: rawProfileAPISignCertificate{
				SignAlg: "ecdsa",
				HashAlg: "sha-512",
				Validity: rawProfileAPISignCertificateValidity{
					NotBeforeOffset: "-1h",
					NotAfterOffset:  "1h",
				},
				KeyConstraints: rawProfileAPISignCertificateKeyConstraints{},
				KeyUsage:       []string{"totallyNotAUsage"},
				BasicConstraints: rawProfileAPISignCertificateBasicConstraints{
					CA: false,
				},
			},
			wantErr: true,
		},
		{
			name: "rejects unsupported extended key usage",
			in: rawProfileAPISignCertificate{
				SignAlg: "ecdsa",
				HashAlg: "sha-512",
				Validity: rawProfileAPISignCertificateValidity{
					NotBeforeOffset: "-1h",
					NotAfterOffset:  "1h",
				},
				KeyConstraints:   rawProfileAPISignCertificateKeyConstraints{},
				ExtendedKeyUsage: []string{"totallyNotAnEKU"},
				BasicConstraints: rawProfileAPISignCertificateBasicConstraints{CA: false},
			},
			wantErr: true,
		},
		{
			name: "rejects unsupported signature/hash algorithm pair",
			in: rawProfileAPISignCertificate{
				SignAlg: "sha3-512",
				HashAlg: "ecdsa",
				Validity: rawProfileAPISignCertificateValidity{
					NotBeforeOffset: "-1h",
					NotAfterOffset:  "1h",
				},
				KeyConstraints:   rawProfileAPISignCertificateKeyConstraints{},
				BasicConstraints: rawProfileAPISignCertificateBasicConstraints{CA: false},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfileAPISignCertificate_validateSKIHashAlgorithm(t *testing.T) {
	validSignCertificate := rawProfileAPISignCertificate{
		SignAlg: "ecdsa",
		HashAlg: "sha-512",
		Validity: rawProfileAPISignCertificateValidity{
			NotBeforeOffset: "-1h",
			NotAfterOffset:  "1h",
		},
		BasicConstraints: rawProfileAPISignCertificateBasicConstraints{CA: false},
	}

	for _, algorithm := range []string{"sha-1", "sha-256", "sha-384", "sha-512", "sha3-256", "sha3-384", "sha3-512"} {
		t.Run("accepts "+algorithm, func(t *testing.T) {
			input := validSignCertificate
			input.SKIHashAlg = algorithm
			if err := input.validate(); err != nil {
				t.Fatalf("validate() error = %v", err)
			}
		})
	}

	t.Run("rejects unknown algorithm", func(t *testing.T) {
		input := validSignCertificate
		input.SKIHashAlg = "md5"
		err := input.validate()
		if err == nil || !strings.Contains(err.Error(), "unsupported SKI hash algorithm: md5") {
			t.Fatalf("validate() error = %v, want unsupported SKI hash algorithm error", err)
		}
	})
}

func TestRawProfile_mapToProfile_mapsSignCertificateFields(t *testing.T) {
	rp := rawProfile{
		Name: "MyProfile",
		API: rawProfileAPI{
			SignCertificate: rawProfileAPISignCertificate{
				SignAlg:    "ecdsa",
				HashAlg:    "sha-512",
				SKIHashAlg: "sha-256",
				Validity: rawProfileAPISignCertificateValidity{
					NotBeforeOffset: "-1h",
					NotAfterOffset:  "24h",
				},
				KeyConstraints: rawProfileAPISignCertificateKeyConstraints{
					Subject: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{
						"rsa": {MinKeySize: 2048, MaxKeySize: 4096},
					},
					Issuer: map[string]rawProfileAPISignCertificateKeyConstraintsLimits{
						"ecdsa": {MinKeySize: 256, MaxKeySize: 521},
					},
				},
				KeyUsage:         []string{c10y.KeyUsageDigitalSignature, c10y.KeyUsageKeyCertSign},
				ExtendedKeyUsage: []string{c10y.ExtKeyUsageClientAuth},
				BasicConstraints: rawProfileAPISignCertificateBasicConstraints{
					CA:                false,
					PathLenConstraint: nil,
				},
			},
		},
	}

	got, err := rp.mapToProfile()
	if err != nil {
		t.Fatalf("mapToProfile() unexpected error: %v", err)
	}

	if got.Name != "MyProfile" {
		t.Fatalf("Name = %q, want %q", got.Name, "MyProfile")
	}
	if got.API.SignCertificate.SignAlg != c10y.ECDSA || got.API.SignCertificate.HashAlg != c10y.SHA_512 {
		t.Fatalf("SignAlg/HashAlg = %q/%q, want %q/%q",
			got.API.SignCertificate.SignAlg, got.API.SignCertificate.HashAlg, c10y.ECDSA, c10y.SHA_512)
	}
	if got.API.SignCertificate.SignatureAlgorithm != x509.ECDSAWithSHA512 {
		t.Fatalf("SignatureAlgorithm = %v, want %v", got.API.SignCertificate.SignatureAlgorithm, x509.ECDSAWithSHA512)
	}
	if got.API.SignCertificate.SKIHashAlg != c10y.SHA_256 {
		t.Fatalf("SKIHashAlg = %q, want %q", got.API.SignCertificate.SKIHashAlg, c10y.SHA_256)
	}
	if got.API.SignCertificate.BasicConstraints.PathLenConstraint != -1 {
		t.Fatalf("PathLenConstraint = %d, want -1 when unset", got.API.SignCertificate.BasicConstraints.PathLenConstraint)
	}

	if !reflect.DeepEqual(got.API.SignCertificate.KeyUsage, []x509.KeyUsage{x509.KeyUsageDigitalSignature, x509.KeyUsageCertSign}) {
		t.Fatalf("KeyUsage = %#v, want %#v", got.API.SignCertificate.KeyUsage,
			[]x509.KeyUsage{x509.KeyUsageDigitalSignature, x509.KeyUsageCertSign})
	}
	if !reflect.DeepEqual(got.API.SignCertificate.ExtendedKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Fatalf("ExtendedKeyUsage = %#v, want %#v", got.API.SignCertificate.ExtendedKeyUsage,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	}

	if got.API.SignCertificate.KeyConstraints.Subject[c10y.RSA].MinKeySize != 2048 ||
		got.API.SignCertificate.KeyConstraints.Subject[c10y.RSA].MaxKeySize != 4096 {
		t.Fatalf("Subject key constraints not mapped correctly: %#v", got.API.SignCertificate.KeyConstraints.Subject[c10y.RSA])
	}
	if got.API.SignCertificate.KeyConstraints.Issuer[c10y.ECDSA].MinKeySize != 256 ||
		got.API.SignCertificate.KeyConstraints.Issuer[c10y.ECDSA].MaxKeySize != 521 {
		t.Fatalf("Issuer key constraints not mapped correctly: %#v", got.API.SignCertificate.KeyConstraints.Issuer[c10y.ECDSA])
	}
}

func TestRawProfileAPIEncryptData_validateAndMap(t *testing.T) {
	tests := []struct {
		name    string
		in      rawProfileAPIEncryptData
		wantErr bool
	}{
		{name: "accepts AES-128-GCM", in: rawProfileAPIEncryptData{EncryptAlg: "AES-GCM", KeySize: 128}},
		{name: "accepts AES-192-GCM", in: rawProfileAPIEncryptData{EncryptAlg: "aes-gcm", KeySize: 192}},
		{name: "accepts AES-256-GCM", in: rawProfileAPIEncryptData{EncryptAlg: "aes-gcm", KeySize: 256}},
		{name: "rejects unsupported algorithm", in: rawProfileAPIEncryptData{EncryptAlg: "aes-cbc", KeySize: 128}, wantErr: true},
		{name: "rejects unsupported key size", in: rawProfileAPIEncryptData{EncryptAlg: "aes-gcm", KeySize: 160}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}

	raw := rawProfile{
		Name: "EncryptionProfile",
		API: rawProfileAPI{EncryptData: rawProfileAPIEncryptData{
			EncryptAlg: "AES-GCM",
			KeySize:    256,
		}},
	}

	got, err := raw.mapToProfile()
	if err != nil {
		t.Fatalf("mapToProfile() error: %v", err)
	}
	if got.API.EncryptData.EncryptAlg != c10y.AES_GCM || got.API.EncryptData.KeySize != 256 {
		t.Fatalf("EncryptData = %#v, want AES-GCM/256", got.API.EncryptData)
	}
}

func TestRawProfile_mapToProfile_defaultsSKIHashAlgorithmToSHA1(t *testing.T) {
	rp := rawProfile{
		Name: "MyProfile",
		API: rawProfileAPI{SignCertificate: rawProfileAPISignCertificate{
			SignAlg: "ecdsa",
			HashAlg: "sha-512",
			Validity: rawProfileAPISignCertificateValidity{
				NotBeforeOffset: "-1h",
				NotAfterOffset:  "1h",
			},
			BasicConstraints: rawProfileAPISignCertificateBasicConstraints{CA: false},
		}},
	}

	got, err := rp.mapToProfile()
	if err != nil {
		t.Fatalf("mapToProfile() unexpected error: %v", err)
	}
	if got.API.SignCertificate.SKIHashAlg != c10y.SHA_1 {
		t.Fatalf("SKIHashAlg = %q, want %q", got.API.SignCertificate.SKIHashAlg, c10y.SHA_1)
	}
}

package profile

import (
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
)

func TestRawProfileAPISignData_validate(t *testing.T) {
	tests := []struct {
		name    string
		profile rawProfileAPISignData
		wantErr string
	}{
		{
			name: "accepts ECDSA",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ECDSA": {MinKeySize: 384, MaxKeySize: 521, HashAlg: "sha-512"},
				},
			},
		},
		{
			name: "accepts multiple algorithm families and ML-DSA parameter-set bounds",
			profile: rawProfileAPISignData{
				SignatureFormat: "DER",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"RSA":    {MinKeySize: 2048, MaxKeySize: 4096, HashAlg: "sha-256"},
					"ECDSA":  {MinKeySize: 256, MaxKeySize: 521, HashAlg: "sha-512"},
					"ML-DSA": {MinKeySize: 65, MaxKeySize: 87},
				},
			},
		},
		{
			name: "rejects unknown key",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ML-DSA-66": {MinKeySize: 65, MaxKeySize: 87},
				},
			},
			wantErr: "unsupported algorithm key",
		},
		{
			name:    "rejects missing algorithm entries",
			profile: rawProfileAPISignData{SignatureFormat: "RAW"},
			wantErr: "must contain at least one algorithm entry",
		},
		{
			name: "rejects missing ECDSA hash",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ECDSA": {MinKeySize: 384, MaxKeySize: 384},
				},
			},
			wantErr: "requires a supported HashAlg",
		},
		{
			name: "rejects ECDSA range between supported curves",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ECDSA": {MinKeySize: 300, MaxKeySize: 383, HashAlg: "sha-512"},
				},
			},
			wantErr: "supported ECDSA sizes",
		},
		{
			name: "rejects weak RSA minimum",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"RSA": {MinKeySize: 1024, MaxKeySize: 4096, HashAlg: "sha-256"},
				},
			},
			wantErr: "below the supported minimum",
		},
		{
			name: "rejects unsatisfiable ML-DSA range",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ML-DSA": {MinKeySize: 50, MaxKeySize: 60},
				},
			},
			wantErr: "supported ML-DSA sizes",
		},
		{
			name: "rejects a hash for ML-DSA",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ML-DSA": {MinKeySize: 65, MaxKeySize: 87, HashAlg: "sha-512"},
				},
			},
			wantErr: "must not set HashAlg",
		},
		{
			name: "rejects removed legacy fields",
			profile: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ECDSA": {MinKeySize: 384, MaxKeySize: 521, HashAlg: "sha-512"},
				},
				LegacySignAlg: stringPtr("ecdsa"),
			},
			wantErr: "uses removed fields",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.profile.validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validate() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validate() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfileAPISignDataRejectsRemovedFieldsFromYAML(t *testing.T) {
	var config rawProfileAPISignData
	if err := yaml.Unmarshal([]byte(`
SigningMode: ""
SignatureFormat: RAW
SignatureAlgorithm:
  ECDSA:
    MinKeySize: 384
    MaxKeySize: 521
    HashAlg: sha-512
`), &config); err != nil {
		t.Fatal(err)
	}
	if err := config.validate(); err == nil || !strings.Contains(err.Error(), "uses removed fields") {
		t.Fatalf("validate() error = %v, want removed-fields error", err)
	}
}

func TestRawProfileAPISignCertificate_validate(t *testing.T) {
	valid := validRawSignCertificateProfile()
	if err := valid.validate(); err != nil {
		t.Fatalf("valid SignCertificate profile rejected: %v", err)
	}

	tests := []struct {
		name    string
		update  func(*rawProfileAPISignCertificate)
		wantErr string
	}{
		{
			name: "rejects unknown issuer algorithm",
			update: func(p *rawProfileAPISignCertificate) {
				p.SignatureAlgorithm["ML-DSA-66"] = rawProfileAlgorithmEntry{MinKeySize: 65, MaxKeySize: 87}
			},
			wantErr: "unsupported algorithm key",
		},
		{
			name: "rejects unknown subject algorithm",
			update: func(p *rawProfileAPISignCertificate) {
				p.SubjectPublicKeyInfo["UNKNOWN"] = rawProfileAlgorithmEntry{MinKeySize: 2048, MaxKeySize: 4096}
			},
			wantErr: "unsupported algorithm key",
		},
		{
			name: "rejects issuer range with no ECDSA curve",
			update: func(p *rawProfileAPISignCertificate) {
				p.SignatureAlgorithm["ECDSA"] = rawProfileAlgorithmEntry{MinKeySize: 300, MaxKeySize: 383, HashAlg: "sha-512"}
			},
			wantErr: "supported ECDSA sizes",
		},
		{
			name: "rejects subject range with no ML-DSA parameter set",
			update: func(p *rawProfileAPISignCertificate) {
				p.SubjectPublicKeyInfo["ML-DSA"] = rawProfileAlgorithmEntry{MinKeySize: 50, MaxKeySize: 60}
			},
			wantErr: "supported ML-DSA sizes",
		},
		{
			name: "rejects removed legacy constraints",
			update: func(p *rawProfileAPISignCertificate) {
				p.LegacyConstraints = &rawProfileAPISignCertificateKeyConstraints{}
			},
			wantErr: "uses removed fields",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := valid
			tt.update(&p)
			err := p.validate()
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validate() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestRawProfileAlgorithmEntriesMapCaseInsensitively(t *testing.T) {
	entries, err := mapAlgorithmEntries(map[string]rawProfileAlgorithmEntry{
		"eCdSa": {MinKeySize: 384, MaxKeySize: 521, HashAlg: "SHA-512"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := entries[c10y.ECDSA]; got != (AlgorithmEntry{MinKeySize: 384, MaxKeySize: 521, HashAlg: c10y.SHA_512}) {
		t.Fatalf("mapped entry = %+v", got)
	}

	err = validateAlgorithmEntries("test", map[string]rawProfileAlgorithmEntry{
		"ECDSA": {MinKeySize: 256, MaxKeySize: 521, HashAlg: "sha-256"},
		"ecdsa": {MinKeySize: 384, MaxKeySize: 521, HashAlg: "sha-512"},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "duplicate algorithm key") {
		t.Fatalf("duplicate normalized keys error = %v", err)
	}
}

func TestRawProfileMapToProfileUsesNewSignatureSchema(t *testing.T) {
	profile, err := (rawProfile{
		Name: "PQ",
		API: rawProfileAPI{
			SignData: rawProfileAPISignData{
				SignatureFormat: "RAW",
				SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
					"ML-DSA": {MinKeySize: 65, MaxKeySize: 87},
				},
			},
			SignCertificate: validRawSignCertificateProfile(),
		},
	}).mapToProfile()
	if err != nil {
		t.Fatal(err)
	}
	if got := profile.API.SignData.SignatureAlgorithm[c10y.MLDSA]; got != (AlgorithmEntry{MinKeySize: 65, MaxKeySize: 87}) {
		t.Fatalf("SignData entry = %+v", got)
	}
	if got := profile.API.SignCertificate.SignatureAlgorithm[c10y.ECDSA]; got.HashAlg != c10y.SHA_512 {
		t.Fatalf("SignCertificate ECDSA hash = %q", got.HashAlg)
	}
	if got := profile.API.SignCertificate.SubjectPublicKeyInfo[c10y.ECDSA]; got.MinKeySize != 256 || got.MaxKeySize != 521 {
		t.Fatalf("SubjectPublicKeyInfo ECDSA entry = %+v", got)
	}
}

func validRawSignCertificateProfile() rawProfileAPISignCertificate {
	return rawProfileAPISignCertificate{
		SignatureAlgorithm: map[string]rawProfileAlgorithmEntry{
			"ECDSA": {MinKeySize: 384, MaxKeySize: 521, HashAlg: "sha-512"},
		},
		SubjectPublicKeyInfo: map[string]rawProfileAlgorithmEntry{
			"RSA":   {MinKeySize: 2048, MaxKeySize: 4096},
			"ECDSA": {MinKeySize: 256, MaxKeySize: 521},
		},
		SKIHashAlg: "sha-256",
		Validity:   rawProfileAPISignCertificateValidity{NotBeforeOffset: "-1h", NotAfterOffset: "24h"},
	}
}

func stringPtr(value string) *string {
	return &value
}

package procedure

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
	protobuf "github.com/open-crypto-broker/crypto-broker-server/internal/gen/cryptobroker/v1"
	"github.com/open-crypto-broker/crypto-broker-server/internal/profile"
)

func TestSignCertificateMLDSA(t *testing.T) {
	loadDefaultProfiles(t)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []c10y.Algorithm{c10y.MLDSA44, c10y.MLDSA65, c10y.MLDSA87} {
		t.Run(string(algorithm), func(t *testing.T) {
			privateKey, err := mldsa.GenerateKey(c10y.MLDSAParameters(algorithm))
			if err != nil {
				t.Fatal(err)
			}
			signatureAlgorithm, err := c10y.ComposeSignatureAlgorithm(algorithm, "")
			if err != nil {
				t.Fatal(err)
			}
			configured := profile.Profile{API: profile.ProfileAPI{SignCertificate: profile.ProfileAPISignCertificate{
				SignatureAlgorithm: map[c10y.Algorithm]profile.AlgorithmEntry{
					c10y.MLDSA: {MinKeySize: 44, MaxKeySize: 87},
				},
				SKIHashAlg: c10y.SHA_256,
				Validity:   profile.ProfileAPISignCertificateValidity{NotBeforeOffset: -time.Hour, NotAfterOffset: 365 * 24 * time.Hour},
				SubjectPublicKeyInfo: map[c10y.Algorithm]profile.AlgorithmEntry{
					c10y.MLDSA: {MinKeySize: 65, MaxKeySize: 87},
					c10y.ECDSA: {MinKeySize: 256, MaxKeySize: 521},
					c10y.RSA:   {MinKeySize: 2048, MaxKeySize: 4096},
				},
				KeyUsage:         []x509.KeyUsage{x509.KeyUsageDigitalSignature},
				BasicConstraints: profile.ProfileAPISignCertificateBasicConstraints{PathLenConstraint: -1},
			}}}
			selectedSignatureAlgorithm, err := certificateSignatureAlgorithm(privateKey, configured)
			if err != nil {
				t.Fatal(err)
			}

			if selectedSignatureAlgorithm != signatureAlgorithm || c10y.SignatureAlgorithmOIDName(selectedSignatureAlgorithm) != strings.ToUpper(string(algorithm)) {
				t.Fatalf("profile selected signature algorithm %v for key %s", selectedSignatureAlgorithm, algorithm)
			}

			privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
			if err != nil {
				t.Fatal(err)
			}
			caTemplate := &x509.Certificate{
				Subject:   pkix.Name{CommonName: "ML-DSA test CA"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * 365 * 24 * time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}
			caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, privateKey.PublicKey(), privateKey)
			if err != nil {
				t.Fatal(err)
			}
			ca, err := x509.ParseCertificate(caDER)
			if err != nil {
				t.Fatal(err)
			}
			caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
			proc := newTestSign()
			for _, subject := range []struct {
				name    string
				key     crypto.Signer
				allowed bool
			}{{"ML-DSA", privateKey, algorithm != c10y.MLDSA44}, {"ECDSA", ecdsaKey, true}, {"RSA", rsaKey, true}} {
				t.Run(subject.name, func(t *testing.T) {
					csrDER, csrErr := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
						Subject: pkix.Name{CommonName: "test client"},
					}, subject.key)
					if csrErr != nil {
						t.Fatal(csrErr)
					}
					request := &protobuf.SignCertificateRequest{
						Csr:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
						CaCert: &caPEM, KeySource: certificateSignKeySource(privateDER),
					}
					parsed, parseErr := proc.parseRawSignRequest(request)
					if parseErr != nil {
						t.Fatal(parseErr)
					}
					certificateDER, issueErr := proc.signCertificate(parsed, configured)
					if !subject.allowed {
						if issueErr == nil {
							t.Fatal("ML-DSA-44 CSR passed ML-DSA-65..87 profile constraints")
						}
						return
					}

					if issueErr != nil {
						t.Fatal(issueErr)
					}

					certificate, parseErr := x509.ParseCertificate(certificateDER)
					if parseErr != nil {
						t.Fatal(parseErr)
					}

					if verifyErr := certificate.CheckSignatureFrom(ca); verifyErr != nil {
						t.Fatal(verifyErr)
					}

					if certificate.SignatureAlgorithm != ca.SignatureAlgorithm || c10y.SignatureAlgorithmOIDName(signatureAlgorithm) != strings.ToUpper(string(algorithm)) {
						t.Fatal("unexpected signature algorithm or descriptor")
					}

					if certificate.Subject.CommonName != "test client" || certificate.Issuer.CommonName != ca.Subject.CommonName || certificate.IsCA || certificate.KeyUsage != x509.KeyUsageDigitalSignature || len(certificate.SubjectKeyId) == 0 || !bytes.Equal(certificate.AuthorityKeyId, ca.SubjectKeyId) {
						t.Fatal("certificate policy or identifiers were not preserved")
					}

					csrDER[len(csrDER)-1] ^= 1
					request.Csr = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
					parsed, parseErr = proc.parseRawSignRequest(request)
					if parseErr != nil {
						t.Fatal(parseErr)
					}

					if _, issueErr = proc.signCertificate(parsed, configured); issueErr == nil {
						t.Fatal("expected tampered CSR to be rejected")
					}
				})
			}

			csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "test client"}}, privateKey)
			if err != nil {
				t.Fatal(err)
			}

			request := &protobuf.SignCertificateRequest{
				Csr:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
				CaCert: &caPEM, KeySource: certificateSignKeySource(privateDER),
			}
			otherKey, err := mldsa.GenerateKey(c10y.MLDSAParameters(algorithm))
			if err != nil {
				t.Fatal(err)
			}

			otherDER, err := x509.MarshalPKCS8PrivateKey(otherKey)
			if err != nil {
				t.Fatal(err)
			}

			for _, key := range [][]byte{otherDER, privateKey.Bytes(), append(bytes.Clone(privateDER), 0), {0x30, 0x00}} {
				request.KeySource = certificateSignKeySource(key)
				parsed, parseErr := proc.parseRawSignRequest(request)
				if parseErr == nil {
					if _, issueErr := proc.signCertificate(parsed, configured); issueErr == nil {
						t.Fatal("expected mismatched private key to be rejected")
					}
				}
			}
			request.KeySource = certificateSignKeySource(privateDER)
			parsed, err := proc.parseRawSignRequest(&protobuf.SignCertificateRequest{Csr: request.GetCsr(), CaCert: &caPEM, KeySource: certificateSignKeySource(privateDER)})
			if err != nil {
				t.Fatal(err)
			}

			for _, otherAlgorithm := range []c10y.Algorithm{c10y.MLDSA44, c10y.MLDSA65, c10y.MLDSA87} {
				if otherAlgorithm == algorithm {
					continue
				}

				incompatible := configured
				paramSizes := map[c10y.Algorithm]int{
					c10y.MLDSA44: 44,
					c10y.MLDSA65: 65,
					c10y.MLDSA87: 87,
				}
				incompatible.API.SignCertificate.SubjectPublicKeyInfo = map[c10y.Algorithm]profile.AlgorithmEntry{
					c10y.MLDSA: {MinKeySize: paramSizes[otherAlgorithm], MaxKeySize: paramSizes[otherAlgorithm]},
				}
				if _, err = proc.signCertificate(parsed, incompatible); err == nil {
					t.Fatal("expected incompatible profile to be rejected")
				}
			}
			t.Run("validity policy", func(t *testing.T) {
				tooLate := time.Now().Add(3 * 365 * 24 * time.Hour)
				parsed.validNotAfter = &tooLate
				if _, err := proc.signCertificate(parsed, configured); err == nil {
					t.Fatal("expected validity beyond profile bounds to be rejected")
				}
				parsed.validNotAfter = nil
			})
			t.Run("signature algorithm mismatch", func(t *testing.T) {
				configured.API.SignCertificate.SignatureAlgorithm = map[c10y.Algorithm]profile.AlgorithmEntry{
					c10y.ECDSA: {MinKeySize: 256, MaxKeySize: 521, HashAlg: c10y.SHA_256},
				}
				configured.API.SignCertificate.SubjectPublicKeyInfo = map[c10y.Algorithm]profile.AlgorithmEntry{
					c10y.MLDSA: {MinKeySize: 44, MaxKeySize: 87},
				}
				if _, err := proc.signCertificate(parsed, configured); err == nil || !strings.Contains(err.Error(), "SignCertificate profile does not allow CA key algorithm") {
					t.Fatalf("expected profile-related issuer algorithm error, got %v", err)
				}
			})
		})
	}
}

var caPrivateKeyPKCS8DER = []byte(
	"\x30\x81\xee\x02\x01\x00\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02" +
		"\x01\x06\x05\x2b\x81\x04\x00\x23\x04\x81\xd6\x30\x81\xd3\x02\x01" +
		"\x01\x04\x42\x00\xb1\xa4\xaf\xc0\x64\xb4\x9d\xf3\xd7\x08\x15\xfb" +
		"\x31\x8d\x27\xb7\x65\x58\x62\x43\xab\x7f\x57\x72\x82\xf1\xfc\xa0" +
		"\x8c\x72\x0c\x4f\x4b\xc9\x62\x7b\x78\x30\x71\x4f\xbe\xed\x29\x75" +
		"\xbb\xd5\xf3\xb5\x2a\xad\x16\x39\xca\x1c\x36\x9f\x3d\xc2\x0e\x8f" +
		"\x32\xc5\x05\x67\x15\xa1\x81\x89\x03\x81\x86\x00\x04\x01\x11\x95" +
		"\xd7\x5b\x41\x94\x4d\x15\x05\x36\xd6\x56\xfc\x8c\x95\x29\x8d\xa4" +
		"\xb6\x50\x6d\x93\x1f\x70\x85\x74\x5c\x66\x0b\x01\x68\xeb\xa2\xc8" +
		"\xec\xd1\x7a\x2a\x00\x1b\x72\xe9\x41\xcf\x8f\xbe\x15\xb0\xfb\x7d" +
		"\xc6\xf4\x0e\xd8\xf3\x1e\xb7\x49\xfa\x78\xf8\x39\x46\x91\x63\x00" +
		"\xf8\x8e\x3b\xfc\x67\xb8\x04\x89\x0f\x46\x60\xcf\x21\x3e\xcc\xaf" +
		"\x01\x72\x5b\x6c\xcb\x22\x52\x8f\xa5\x72\xc5\xcd\x59\xae\x1a\xed" +
		"\x99\x86\x60\xf1\x2f\x24\x34\x5c\x64\xe6\x90\x10\xb8\x02\x7d\x2f" +
		"\x74\x8c\x03\xd3\xe3\x9c\x9e\x7c\xb9\x08\xb2\x01\x16\xab\x8e\x5b" +
		"\x28",
)

func TestNewSign(t *testing.T) {
	p := newTestSign()
	if p == nil {
		t.Fatalf("expected non-nil")
	}
}

func TestSign_Execute(t *testing.T) {
	loadDefaultProfiles(t)

	caCertPEM := `-----BEGIN CERTIFICATE-----
MIIC7DCCAk2gAwIBAgIUcy7fW7YwJWYg5YC1VIK+27ly8yYwCgYIKoZIzj0EAwQw
fjELMAkGA1UEBhMCREUxEDAOBgNVBAgMB0JhdmFyaWExGjAYBgNVBAoMEVRlc3Qt
T3JnYW5pemF0aW9uMR0wGwYDVQQLDBRUZXN0LU9yZ2FuaXphdGlvbi1DQTEiMCAG
A1UEAwwZVGVzdC1Pcmdhbml6YXRpb24tUm9vdC1DQTAeFw0yMzAxMDEwMTAxMDFa
Fw0zMzAxMDEwMTAxMDFaMH4xCzAJBgNVBAYTAkRFMRAwDgYDVQQIDAdCYXZhcmlh
MRowGAYDVQQKDBFUZXN0LU9yZ2FuaXphdGlvbjEdMBsGA1UECwwUVGVzdC1Pcmdh
bml6YXRpb24tQ0ExIjAgBgNVBAMMGVRlc3QtT3JnYW5pemF0aW9uLVJvb3QtQ0Ew
gZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAERlddbQZRNFQU21lb8jJUpjaS2UG2T
H3CFdFxmCwFo66LI7NF6KgAbculBz4++FbD7fcb0DtjzHrdJ+nj4OUaRYwD4jjv8
Z7gEiQ9GYM8hPsyvAXJbbMsiUo+lcsXNWa4a7ZmGYPEvJDRcZOaQELgCfS90jAPT
45yefLkIsgEWq45bKKNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8E
BAMCAYYwHQYDVR0OBBYEFCYxHAX0Wr6I9FIybAP6+p2xnPRyMB8GA1UdIwQYMBaA
FCYxHAX0Wr6I9FIybAP6+p2xnPRyMAoGCCqGSM49BAMEA4GMADCBiAJCAUgiYrF4
H6K3+1vqastXKjfhnv12eNOZuv+Awo0Q1RPqYHhZxF5x5gykw0clhgy6wfmqB+Km
dAHEn4LToNX0cl1oAkIB8Cv/F/7TJ0tJn0FpwtCBbNWzlUpz6TJj2wz5e4t80dzi
DKXl/HVVm/pvigXURZC+DzE90ztDcthH55yHm+sMhuE=
-----END CERTIFICATE-----`

	csrPEM := `-----BEGIN CERTIFICATE REQUEST-----
MIIBXzCCAQUCAQAwgaIxCzAJBgNVBAYTAkRFMREwDwYDVQQKDAhUZXN0IE9yZzEl
MCMGA1UECwwcVGVzdCBPcmcgQ2VydGlmaWNhdGUgU2VydmljZTEMMAoGA1UECwwD
RGV2MSEwHwYDVQQLDBhzdGFnaW5nLWNlcnRpZmljYXRlcy0xMDExDTALBgNVBAcM
BHRlc3QxGTAXBgNVBAMMEHRlc3QtY29tbW9uLW5hbWUwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATznFqF7j2Gbsvmv96hkY6WLYC4V0A/AHmxxaHYNyJlu5mJLHC0
b9jEuGIuifnfJjMUqPXbXVNkGp8lSIgyfJIJoAAwCgYIKoZIzj0EAwIDSAAwRQIh
ALeIB2/wKr3HtLRsmlYYoUAJPkw2vAXj9kiBUwhGw2hFAiBP9PTPCcOIZN50n9C0
NrPbJOOC/7QNdsuxmDFGEapyZg==
-----END CERTIFICATE REQUEST-----`

	p := newTestSign()

	caCertPtr := &caCertPEM

	t.Run("DER output", func(t *testing.T) {
		resp, err := p.Execute(&protobuf.SignCertificateRequest{
			Profile:      "Default",
			Csr:          csrPEM,
			KeySource:    certificateSignKeySource(caPrivateKeyPKCS8DER),
			CaCert:       caCertPtr,
			OutputFormat: protobuf.SignOutputFormat_SIGN_OUTPUT_FORMAT_DER,
		})
		if err != nil {
			t.Fatalf("Execute() error: %v", err)
		}
		derBytes := resp.GetDer()
		if len(derBytes) == 0 {
			t.Fatalf("expected non-empty SignedCertificateDer")
		}
		cert, err := x509.ParseCertificate(derBytes)
		if err != nil {
			t.Fatalf("failed to parse returned certificate DER: %v", err)
		}
		if len(cert.Raw) == 0 {
			t.Fatalf("expected parsed certificate with raw bytes")
		}
	})

	t.Run("PEM output", func(t *testing.T) {
		resp, err := p.Execute(&protobuf.SignCertificateRequest{
			Profile:      "Default",
			Csr:          csrPEM,
			KeySource:    certificateSignKeySource(caPrivateKeyPKCS8DER),
			CaCert:       caCertPtr,
			OutputFormat: protobuf.SignOutputFormat_SIGN_OUTPUT_FORMAT_PEM,
		})
		if err != nil {
			t.Fatalf("Execute() error: %v", err)
		}
		pemStr := resp.GetPem()
		if !strings.HasPrefix(pemStr, "-----BEGIN CERTIFICATE-----") {
			t.Fatalf("expected PEM certificate, got: %s", pemStr)
		}
		block, _ := pem.Decode([]byte(pemStr))
		if block == nil {
			t.Fatalf("failed to PEM-decode SignedCertificatePem")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("failed to parse certificate from PEM: %v", err)
		}
		if len(cert.Raw) == 0 {
			t.Fatalf("expected parsed certificate with raw bytes")
		}
	})

	t.Run("reject PEM signing key", func(t *testing.T) {
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caPrivateKeyPKCS8DER})
		_, err := p.Execute(&protobuf.SignCertificateRequest{
			Profile: "Default", Csr: csrPEM, KeySource: certificateSignKeySource(keyPEM),
			CaCert: caCertPtr, OutputFormat: protobuf.SignOutputFormat_SIGN_OUTPUT_FORMAT_DER,
		})
		if err == nil {
			t.Fatal("expected PEM signing key to be rejected")
		}
	})
}

func TestSign_parseRawSignRequest(t *testing.T) {
	csrPEM := `-----BEGIN CERTIFICATE REQUEST-----
MIIBXzCCAQUCAQAwgaIxCzAJBgNVBAYTAkRFMREwDwYDVQQKDAhUZXN0IE9yZzEl
MCMGA1UECwwcVGVzdCBPcmcgQ2VydGlmaWNhdGUgU2VydmljZTEMMAoGA1UECwwD
RGV2MSEwHwYDVQQLDBhzdGFnaW5nLWNlcnRpZmljYXRlcy0xMDExDTALBgNVBAcM
BHRlc3QxGTAXBgNVBAMMEHRlc3QtY29tbW9uLW5hbWUwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATznFqF7j2Gbsvmv96hkY6WLYC4V0A/AHmxxaHYNyJlu5mJLHC0
b9jEuGIuifnfJjMUqPXbXVNkGp8lSIgyfJIJoAAwCgYIKoZIzj0EAwIDSAAwRQIh
ALeIB2/wKr3HtLRsmlYYoUAJPkw2vAXj9kiBUwhGw2hFAiBP9PTPCcOIZN50n9C0
NrPbJOOC/7QNdsuxmDFGEapyZg==
-----END CERTIFICATE REQUEST-----`
	caCertPEM := `-----BEGIN CERTIFICATE-----
MIIC7DCCAk2gAwIBAgIUcy7fW7YwJWYg5YC1VIK+27ly8yYwCgYIKoZIzj0EAwQw
fjELMAkGA1UEBhMCREUxEDAOBgNVBAgMB0JhdmFyaWExGjAYBgNVBAoMEVRlc3Qt
T3JnYW5pemF0aW9uMR0wGwYDVQQLDBRUZXN0LU9yZ2FuaXphdGlvbi1DQTEiMCAG
A1UEAwwZVGVzdC1Pcmdhbml6YXRpb24tUm9vdC1DQTAeFw0yMzAxMDEwMTAxMDFa
Fw0zMzAxMDEwMTAxMDFaMH4xCzAJBgNVBAYTAkRFMRAwDgYDVQQIDAdCYXZhcmlh
MRowGAYDVQQKDBFUZXN0LU9yZ2FuaXphdGlvbjEdMBsGA1UECwwUVGVzdC1Pcmdh
bml6YXRpb24tQ0ExIjAgBgNVBAMMGVRlc3QtT3JnYW5pemF0aW9uLVJvb3QtQ0Ew
gZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAERlddbQZRNFQU21lb8jJUpjaS2UG2T
H3CFdFxmCwFo66LI7NF6KgAbculBz4++FbD7fcb0DtjzHrdJ+nj4OUaRYwD4jjv8
Z7gEiQ9GYM8hPsyvAXJbbMsiUo+lcsXNWa4a7ZmGYPEvJDRcZOaQELgCfS90jAPT
45yefLkIsgEWq45bKKNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8E
BAMCAYYwHQYDVR0OBBYEFCYxHAX0Wr6I9FIybAP6+p2xnPRyMB8GA1UdIwQYMBaA
FCYxHAX0Wr6I9FIybAP6+p2xnPRyMAoGCCqGSM49BAMEA4GMADCBiAJCAUgiYrF4
H6K3+1vqastXKjfhnv12eNOZuv+Awo0Q1RPqYHhZxF5x5gykw0clhgy6wfmqB+Km
dAHEn4LToNX0cl1oAkIB8Cv/F/7TJ0tJn0FpwtCBbNWzlUpz6TJj2wz5e4t80dzi
DKXl/HVVm/pvigXURZC+DzE90ztDcthH55yHm+sMhuE=
-----END CERTIFICATE-----`

	proc := newTestSign()

	caCertPtr := &caCertPEM

	input, err := proc.parseRawSignRequest(&protobuf.SignCertificateRequest{
		Csr:       csrPEM,
		CaCert:    caCertPtr,
		KeySource: certificateSignKeySource(caPrivateKeyPKCS8DER),
	})
	if err != nil {
		t.Fatalf("parseRawSignRequest() error: %v", err)
	}
	if input.csr == nil {
		t.Fatalf("expected parsed CSR")
	}
	if input.caCert == nil {
		t.Fatalf("expected parsed CA cert")
	}
	if input.caPrivateKey == nil {
		t.Fatalf("expected parsed CA private key")
	}

	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatalf("expected CSR PEM to decode")
	}
}

func certificateSignKeySource(key []byte) *protobuf.SignKeySource {
	return &protobuf.SignKeySource{Source: &protobuf.SignKeySource_Single{
		Single: &protobuf.KeySource{Source: &protobuf.KeySource_RawKey{RawKey: key}},
	}}
}

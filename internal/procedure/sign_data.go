package procedure

import (
	"crypto/mldsa"
	"fmt"
	"strings"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
	protobuf "github.com/open-crypto-broker/crypto-broker-server/internal/gen/cryptobroker/v1"
	"github.com/open-crypto-broker/crypto-broker-server/internal/profile"
)

// SignData signs arbitrary input using an algorithm permitted by the profile.
type SignData struct {
	cryptographicEngineNative *c10y.LibraryNative
}

func NewSignData(cryptographicEngineNative *c10y.LibraryNative) *SignData {
	return &SignData{cryptographicEngineNative: cryptographicEngineNative}
}

func (procedure *SignData) Execute(req *protobuf.SignDataRequest) (*protobuf.SignDataResponse, error) {
	reqProfile, err := profile.Retrieve(req.GetProfile())
	if err != nil {
		return nil, ArgumentError("could not retrieve profile, err: %w", err)
	}
	format, err := effectiveSignatureFormat(req.GetSignatureFormat(), signatureFormatWasSet(req), reqProfile.API.SignData.SignatureFormat)
	if err != nil {
		return nil, err
	}

	privateKey, algorithm, concreteAlgorithm, entry, err := signingPrivateKey(req.GetKeySource(), reqProfile)
	if err != nil {
		return nil, err
	}

	if algorithm == c10y.MLDSA {
		mldsaPrivateKey, ok := privateKey.(*mldsa.PrivateKey)
		if !ok {
			return nil, ArgumentError("SignData ML-DSA profile received an incompatible private key")
		}

		return procedure.executeMLDSAWithKey(req, reqProfile, format, mldsaPrivateKey, concreteAlgorithm)
	}

	engine, err := signingEngine(procedure.cryptographicEngineNative, algorithm, entry.HashAlg)
	if err != nil {
		return nil, err
	}
	signature, err := engine.SignData(c10y.SignDataInput{
		PrivateKey: privateKey,
		Data:       req.GetInput(),
		SignAlg:    algorithm,
		HashAlg:    entry.HashAlg,
	})
	if err != nil {
		return nil, ArgumentError("could not sign data: %w", err)
	}
	signature, err = encodeSignature(format, privateKey, signature)
	if err != nil {
		return nil, err
	}

	return &protobuf.SignDataResponse{
		Signature: signature,
		Metadata:  req.GetMetadata(),
		Descriptor_: &protobuf.CryptoDescriptor{
			Profile:   reqProfile.Name,
			Operation: "SignData",
			Algorithm: fmt.Sprintf("%s-with-%s", algorithm.String(), entry.HashAlg.String()),
		},
	}, nil
}

func (procedure *SignData) executeMLDSA(req *protobuf.SignDataRequest, reqProfile profile.Profile, format protobuf.SignatureFormat) (*protobuf.SignDataResponse, error) {
	privateKey, algorithm, concreteAlgorithm, _, err := signingPrivateKey(req.GetKeySource(), reqProfile)
	if err != nil {
		return nil, err
	}
	if algorithm != c10y.MLDSA {
		return nil, ArgumentError("SignData profile does not select an ML-DSA key")
	}

	mldsaPrivateKey, ok := privateKey.(*mldsa.PrivateKey)
	if !ok {
		return nil, ArgumentError("SignData ML-DSA profile received an incompatible private key")
	}

	return procedure.executeMLDSAWithKey(req, reqProfile, format, mldsaPrivateKey, concreteAlgorithm)
}

func (procedure *SignData) executeMLDSAWithKey(req *protobuf.SignDataRequest, reqProfile profile.Profile, format protobuf.SignatureFormat, privateKey *mldsa.PrivateKey, algorithm c10y.Algorithm) (*protobuf.SignDataResponse, error) {
	signature, err := procedure.cryptographicEngineNative.SignMLDSAData(c10y.MLDSASignDataInput{PrivateKey: privateKey, Data: req.GetInput()})
	if err != nil {
		return nil, ArgumentError("could not sign data: %w", err)
	}

	signature, err = encodeSignature(format, privateKey, signature)
	if err != nil {
		return nil, err
	}

	return &protobuf.SignDataResponse{Signature: signature, Metadata: req.GetMetadata(), Descriptor_: &protobuf.CryptoDescriptor{
		Profile: reqProfile.Name, Operation: "SignData", Algorithm: strings.ToUpper(algorithm.String()),
	}}, nil
}

func signingEngine(engine *c10y.LibraryNative, algorithm, hashAlgorithm c10y.Algorithm) (*c10y.LibraryNative, error) {
	settings := profile.Settings()
	if settings.CryptoLibrary != c10y.LibNative {
		return nil, ArgumentError("unknown '%s' cryptographic engine, available values: %v", settings.CryptoLibrary, c10y.SupportedCryptographicLibraries)
	}
	if !algorithm.IsSupported(c10y.SignDataSigning) || !hashAlgorithm.IsSupported(c10y.SignDataHashing) {
		return nil, ArgumentError("profile does not contain a supported SignData configuration")
	}

	return engine, nil
}

func signingPrivateKey(keySource *protobuf.SignKeySource, p profile.Profile) (any, c10y.Algorithm, c10y.Algorithm, profile.AlgorithmEntry, error) {
	key, err := singleRawSigningKey(keySource)
	if err != nil {
		return nil, "", "", profile.AlgorithmEntry{}, err
	}

	privateKey, err := c10y.ParsePrivateKeyFromPKCS8DER(key)
	if err != nil {
		return nil, "", "", profile.AlgorithmEntry{}, ArgumentError("could not parse private key: %w", err)
	}

	algorithm, concreteAlgorithm, _, err := c10y.KeyAlgorithmAndSize(privateKey)
	if err != nil {
		return nil, "", "", profile.AlgorithmEntry{}, ArgumentError("unsupported SignData private key: %w", err)
	}

	entry, ok := p.API.SignData.SignatureAlgorithm[algorithm]
	if !ok {
		return nil, "", "", profile.AlgorithmEntry{}, ArgumentError("SignData profile does not allow private key algorithm %q", algorithm)
	}

	if err := c10y.ValidatePrivateKey(privateKey, keySizeConstraints(p.API.SignData.SignatureAlgorithm)); err != nil {
		return nil, "", "", profile.AlgorithmEntry{}, ArgumentError("private key does not satisfy SignData profile constraints: %w", err)
	}

	return privateKey, algorithm, concreteAlgorithm, entry, nil
}

func singleRawSigningKey(keySource *protobuf.SignKeySource) ([]byte, error) {
	if keySource == nil || keySource.GetSingle() == nil {
		return nil, ArgumentError("keySource.single is required")
	}

	single := keySource.GetSingle()
	if len(single.GetRawKey()) > 0 {
		return single.GetRawKey(), nil
	}
	if single.GetKeyId() != "" {
		return nil, ArgumentError("keySource.single.keyId is not supported without a KMS implementation")
	}

	return nil, ArgumentError("keySource.single.rawKey is required")
}

package procedure

import (
	"crypto/mldsa"

	"github.com/open-crypto-broker/crypto-broker-server/internal/c10y"
	protobuf "github.com/open-crypto-broker/crypto-broker-server/internal/gen/cryptobroker/v1"
	"github.com/open-crypto-broker/crypto-broker-server/internal/profile"
)

// VerifyData verifies arbitrary input using an algorithm permitted by the profile.
type VerifyData struct {
	cryptographicEngineNative *c10y.LibraryNative
}

func NewVerifyData(cryptographicEngineNative *c10y.LibraryNative) *VerifyData {
	return &VerifyData{cryptographicEngineNative: cryptographicEngineNative}
}

func (procedure *VerifyData) Execute(req *protobuf.VerifyDataRequest) (*protobuf.VerifyDataResponse, error) {
	reqProfile, err := profile.Retrieve(req.GetProfile())
	if err != nil {
		return nil, ArgumentError("could not retrieve profile, err: %w", err)
	}
	format, err := effectiveSignatureFormat(req.GetSignatureFormat(), signatureFormatWasSet(req), reqProfile.API.SignData.SignatureFormat)
	if err != nil {
		return nil, err
	}

	key, err := singleRawSigningKey(req.GetKeySource())
	if err != nil {
		return nil, err
	}
	publicKey, err := c10y.ParsePublicKeyFromDER(key)
	if err != nil {
		return nil, ArgumentError("could not parse public key: %w", err)
	}
	algorithm, _, _, err := c10y.KeyAlgorithmAndSize(publicKey)
	if err != nil {
		return nil, ArgumentError("unsupported SignData public key: %w", err)
	}

	entry, ok := reqProfile.API.SignData.SignatureAlgorithm[algorithm]
	if !ok {
		return nil, ArgumentError("SignData profile does not allow public key algorithm %q", algorithm)
	}

	if validationErr := c10y.ValidatePublicKey(publicKey, keySizeConstraints(reqProfile.API.SignData.SignatureAlgorithm)); validationErr != nil {
		return nil, ArgumentError("public key does not satisfy SignData profile constraints: %w", validationErr)
	}

	if algorithm == c10y.MLDSA {
		mldsaPublicKey, ok := publicKey.(*mldsa.PublicKey)
		if !ok {
			return nil, ArgumentError("VerifyData ML-DSA profile received an incompatible public key")
		}

		return procedure.executeMLDSAWithKey(req, format, mldsaPublicKey)
	}
	engine, err := signingEngine(procedure.cryptographicEngineNative, algorithm, entry.HashAlg)
	if err != nil {
		return nil, err
	}
	signature, err := decodeSignature(format, publicKey, req.GetSignature())
	if err != nil {
		return nil, err
	}
	valid, err := engine.VerifyData(c10y.VerifyDataInput{
		PublicKey: publicKey,
		Data:      req.GetInput(),
		Signature: signature,
		SignAlg:   algorithm,
		HashAlg:   entry.HashAlg,
	})
	if err != nil {
		return nil, ArgumentError("could not verify data: %w", err)
	}

	return &protobuf.VerifyDataResponse{Valid: valid, Metadata: req.GetMetadata()}, nil
}

func (procedure *VerifyData) executeMLDSA(req *protobuf.VerifyDataRequest, reqProfile profile.Profile, format protobuf.SignatureFormat) (*protobuf.VerifyDataResponse, error) {
	publicKeyBytes, err := singleRawSigningKey(req.GetKeySource())
	if err != nil {
		return nil, err
	}
	parsedKey, err := c10y.ParsePublicKeyFromDER(publicKeyBytes)
	if err != nil {
		return nil, ArgumentError("could not parse ML-DSA public key: %w", err)
	}
	publicKey, ok := parsedKey.(*mldsa.PublicKey)
	if !ok {
		return nil, ArgumentError("SignData profile does not select an ML-DSA public key")
	}

	algorithm, _, _, err := c10y.KeyAlgorithmAndSize(publicKey)
	if err != nil {
		return nil, ArgumentError("unsupported ML-DSA public key: %w", err)
	}

	if algorithm != c10y.MLDSA {
		return nil, ArgumentError("SignData profile does not select an ML-DSA public key")
	}

	if _, ok := reqProfile.API.SignData.SignatureAlgorithm[algorithm]; !ok {
		return nil, ArgumentError("SignData profile does not allow public key algorithm %q", algorithm)
	}

	if err := c10y.ValidatePublicKey(publicKey, keySizeConstraints(reqProfile.API.SignData.SignatureAlgorithm)); err != nil {
		return nil, ArgumentError("public key does not satisfy SignData profile constraints: %w", err)
	}

	return procedure.executeMLDSAWithKey(req, format, publicKey)
}

func (procedure *VerifyData) executeMLDSAWithKey(req *protobuf.VerifyDataRequest, format protobuf.SignatureFormat, publicKey *mldsa.PublicKey) (*protobuf.VerifyDataResponse, error) {
	signature, err := decodeSignature(format, publicKey, req.GetSignature())
	if err != nil {
		return nil, err
	}
	valid, err := procedure.cryptographicEngineNative.VerifyMLDSAData(c10y.MLDSAVerifyDataInput{PublicKey: publicKey, Data: req.GetInput(), Signature: signature})
	if err != nil {
		return nil, ArgumentError("could not verify data: %w", err)
	}
	return &protobuf.VerifyDataResponse{Valid: valid, Metadata: req.GetMetadata()}, nil
}

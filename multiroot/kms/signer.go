package kms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
)

type client interface {
	GetPublicKey(ctx context.Context, params *awskms.GetPublicKeyInput, optFns ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, params *awskms.SignInput, optFns ...func(*awskms.Options)) (*awskms.SignOutput, error)
}

// Signer is a minimal AWS KMS-backed crypto.Signer for multirootca.
type Signer struct {
	client client
	keyID  string
	pub    crypto.PublicKey
}

// New creates a KMS-backed signer using the default AWS SDK chain.
func New(ctx context.Context, keyID string) (crypto.Signer, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}

	return newSignerWithClient(ctx, awskms.NewFromConfig(cfg), keyID)
}

func newSignerWithClient(ctx context.Context, kmsClient client, keyID string) (*Signer, error) {
	resp, err := kmsClient.GetPublicKey(ctx, &awskms.GetPublicKeyInput{KeyId: &keyID})
	if err != nil {
		return nil, err
	}

	pub, err := x509.ParsePKIXPublicKey(resp.PublicKey)
	if err != nil {
		return nil, err
	}

	return &Signer{client: kmsClient, keyID: keyID, pub: pub}, nil
}

func (s *Signer) Public() crypto.PublicKey {
	return s.pub
}

func (s *Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		return nil, errors.New("kms: signer options are required")
	}

	algorithm, err := signingAlgorithm(s.pub, opts)
	if err != nil {
		return nil, err
	}

	resp, err := s.client.Sign(context.Background(), &awskms.SignInput{
		KeyId:            &s.keyID,
		Message:          digest,
		MessageType:      kmstypes.MessageTypeDigest,
		SigningAlgorithm: algorithm,
	})
	if err != nil {
		return nil, err
	}

	return resp.Signature, nil
}

func signingAlgorithm(pub crypto.PublicKey, opts crypto.SignerOpts) (kmstypes.SigningAlgorithmSpec, error) {
	hash := opts.HashFunc()

	switch pub.(type) {
	case *rsa.PublicKey:
		if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
			if pssOpts.Hash != 0 {
				hash = pssOpts.Hash
			}
			switch hash {
			case crypto.SHA256:
				return kmstypes.SigningAlgorithmSpecRsassaPssSha256, nil
			case crypto.SHA384:
				return kmstypes.SigningAlgorithmSpecRsassaPssSha384, nil
			case crypto.SHA512:
				return kmstypes.SigningAlgorithmSpecRsassaPssSha512, nil
			default:
				return "", fmt.Errorf("kms: unsupported RSA-PSS hash %v", hash)
			}
		}

		switch hash {
		case crypto.SHA256:
			return kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256, nil
		case crypto.SHA384:
			return kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha384, nil
		case crypto.SHA512:
			return kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha512, nil
		default:
			return "", fmt.Errorf("kms: unsupported RSA hash %v", hash)
		}
	case *ecdsa.PublicKey:
		switch hash {
		case crypto.SHA256:
			return kmstypes.SigningAlgorithmSpecEcdsaSha256, nil
		case crypto.SHA384:
			return kmstypes.SigningAlgorithmSpecEcdsaSha384, nil
		case crypto.SHA512:
			return kmstypes.SigningAlgorithmSpecEcdsaSha512, nil
		default:
			return "", fmt.Errorf("kms: unsupported ECDSA hash %v", hash)
		}
	default:
		return "", fmt.Errorf("kms: unsupported public key type %T", pub)
	}
}

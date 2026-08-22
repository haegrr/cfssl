package kms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
)

type stubClient struct {
	publicKeyResp *awskms.GetPublicKeyOutput
	publicKeyErr  error
	signResp      *awskms.SignOutput
	signErr       error
	signInput     *awskms.SignInput
}

func (s *stubClient) GetPublicKey(ctx context.Context, params *awskms.GetPublicKeyInput, optFns ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error) {
	return s.publicKeyResp, s.publicKeyErr
}

func (s *stubClient) Sign(ctx context.Context, params *awskms.SignInput, optFns ...func(*awskms.Options)) (*awskms.SignOutput, error) {
	s.signInput = params
	return s.signResp, s.signErr
}

func TestNewSignerWithClient(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	client := &stubClient{publicKeyResp: &awskms.GetPublicKeyOutput{PublicKey: pubDER}}
	signer, err := newSignerWithClient(context.Background(), client, "alias/test")
	if err != nil {
		t.Fatal(err)
	}

	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected RSA public key, got %T", signer.Public())
	}

	if pub.N.Cmp(key.PublicKey.N) != 0 {
		t.Fatal("public key mismatch")
	}
}

func TestSignRSAPKCS1(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	client := &stubClient{signResp: &awskms.SignOutput{Signature: []byte("sig")}}
	signer := &Signer{client: client, keyID: "alias/test", pub: &key.PublicKey}

	resp, err := signer.Sign(nil, []byte("digest"), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}

	if string(resp) != "sig" {
		t.Fatalf("unexpected signature: %q", resp)
	}

	if client.signInput.SigningAlgorithm != kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256 {
		t.Fatalf("unexpected signing algorithm: %s", client.signInput.SigningAlgorithm)
	}
}

func TestSignECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	client := &stubClient{signResp: &awskms.SignOutput{Signature: []byte("sig")}}
	signer := &Signer{client: client, keyID: "alias/test", pub: &key.PublicKey}

	_, err = signer.Sign(nil, []byte("digest"), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}

	if client.signInput.SigningAlgorithm != kmstypes.SigningAlgorithmSpecEcdsaSha256 {
		t.Fatalf("unexpected signing algorithm: %s", client.signInput.SigningAlgorithm)
	}
}

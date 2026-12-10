package state

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"testing"
	"time"

	"github.com/golang/mock/gomock"

	"sigsum.org/log-go/internal/mocks/db"
	"sigsum.org/log-go/internal/witness"

	"sigsum.org/sigsum-go/v2/pkg/checkpoint"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

// TestSigner implements the signer interface.  It can be used to mock
// an Ed25519 signer that always return the same public key,
// signature, and error.
// NOTE: Code duplication with internal/node/secondary/endpoint_internal_test.go
type TestSigner struct {
	PublicKey crypto.Ed25519PublicKey
	Signature crypto.Ed25519Signature
	Error     error
}

func (ts *TestSigner) Public() crypto.PublicKey {
	return &ts.PublicKey
}

func (ts *TestSigner) Sign(_ []byte) (crypto.Signature, error) {
	return ts.Signature[:], ts.Error
}

const testWitnessTimestamp = 1234

func TestNewStateManagerSingle(t *testing.T) {
	_, signer, err := crypto.NewEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []struct {
		description string
		thErr       error
	}{
		{"valid", nil},
	} {
		func() {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			trillianClient := db.NewMockClient(ctrl)

			tmpFile, err := os.CreateTemp("", "sigsum-log-test-sth")
			if err != nil {
				t.Fatal(err)
			}
			defer tmpFile.Close()
			defer os.Remove(tmpFile.Name())
			emptyTh := merkle.NewEmptyTreeHead()
			emptySth, err := types.SignTreeHead(signer, &emptyTh)
			if err != nil {
				t.Fatal(err)
			}
			if err := emptySth.ToASCII(tmpFile); err != nil {
				t.Fatal(err)
			}
			if err := tmpFile.Close(); err != nil {
				t.Fatal(err)
			}
			// This test uses no secondary.
			sm, err := NewStateManagerSingle(trillianClient, signer, time.Duration(0), nil, &crypto.Ed25519PublicKey{}, tmpFile.Name())
			if got, want := err != nil, table.description != "valid"; got != want {
				t.Errorf("got error %v but wanted %v in test %q: %v", got, want, table.description, err)
			}
			if err != nil {
				return
			}

			if got, want := sm.signedTreeHead.Size, emptyTh.Size; got != want {
				t.Errorf("%q: got tree size %d but wanted %d", table.description, got, want)
			}
			if got, want := sm.signedTreeHead.RootHash[:], emptyTh.RootHash[:]; !bytes.Equal(got, want) {
				t.Errorf("%q: got tree hash %x but wanted %x", table.description, got, want)
			}
		}()
	}
}

func TestSignedTreeHead(t *testing.T) {
	want := types.SignedTreeHead{TreeHead: merkle.TreeHead{Size: 5}}
	sm := StateManagerSingle{
		signedTreeHead: want,
	}
	if got := sm.SignedTreeHead(); got != want {
		t.Errorf("got signed tree head\n\t%v\nbut wanted\n\t%v", got, want)
	}
}

func TestCosignedTreeHead(t *testing.T) {
	sth := types.SignedTreeHead{TreeHead: merkle.TreeHead{Size: 5}}
	want := types.CosignedTreeHead{SignedTreeHead: sth}
	sm := StateManagerSingle{
		signedTreeHead: sth,
		cosignedCheckpoint: witness.CosignedCheckpoint{
			Checkpoint: checkpoint.Checkpoint{
				TreeHead:  sth.TreeHead,
				Signature: sth.Signature,
			},
		},
	}
	if got := sm.CosignedTreeHead(); !equalCosignedTreeHead(got, want) {
		t.Errorf("got signed tree head\n\t%v\nbut wanted\n\t%v", got, want)
	}
}

func equalCosignedTreeHead(a, b types.CosignedTreeHead) bool {
	return a.SignedTreeHead == b.SignedTreeHead && maps.Equal(a.Cosignatures, b.Cosignatures)
}

func TestCheckpoint(t *testing.T) {
	sth := types.SignedTreeHead{TreeHead: merkle.TreeHead{Size: 5}}
	want := witness.CosignedCheckpoint{TreeHead: sth.TreeHead}
	sm := StateManagerSingle{
		cosignedCheckpoint: witness.CosignedCheckpoint{
			TreeHead: sth.TreeHead,
		},
	}
	if got := sm.CosignedCheckpoint(); !equalCosignedCheckpoint(got, want) {
		t.Errorf("got checkpoint\n\t%v\nbut wanted\n\t%v", got, want)
	}
}

func equalCosignedCheckpoint(a, b witness.CosignedCheckpoint) bool {
	return a.Checkpoint == b.Checkpoint && maps.Equal(a.Cosignatures, b.Cosignatures)
}

func TestRotate(t *testing.T) {
	// Log and witness keys.
	lPub, lSigner := mustKeyPair(t)
	wPub, wSigner := mustKeyPair(t)

	signerErr := TestSigner{lPub, crypto.Ed25519Signature{}, fmt.Errorf("err")}

	wKeyHash := crypto.HashBytes(wPub[:])
	wKeyName := types.SigsumCheckpointOrigin(&wPub)
	wKeyId := checkpoint.NewKeyId(wKeyName, checkpoint.SigTypeCosignature, &wPub)

	for _, table := range []struct {
		desc            string
		signErr         bool
		signedSize      uint64
		nextSize        uint64
		withCosignature bool
	}{
		{
			desc:     "empty",
			nextSize: 1,
		},
		{
			desc:       "1->2",
			signedSize: 1,
			nextSize:   2,
		},
		{
			desc:            "cosignatures",
			signedSize:      2,
			nextSize:        4,
			withCosignature: true,
		},
		{
			desc:       "sign failure",
			signErr:    true,
			signedSize: 1,
			nextSize:   2,
		},
	} {
		var signer crypto.Signer
		if table.signErr {
			signer = &signerErr
		} else {
			signer = lSigner
		}
		sth := mustSignTreehead(t, lSigner, table.signedSize)
		nth := merkle.TreeHead{Size: table.nextSize}
		var storedSth types.SignedTreeHead
		origin := types.SigsumCheckpointOrigin(&lPub)
		sm := StateManagerSingle{
			signer:         signer,
			origin:         origin,
			keyId:          checkpoint.NewLogKeyId(origin, &lPub),
			signedTreeHead: sth,
			storeSth: func(sth *types.SignedTreeHead) error {
				storedSth = *sth
				return nil
			},
		}
		err := sm.rotate(context.Background(), &nth, func(_ context.Context, sth *types.SignedTreeHead) witness.CosignedCheckpoint {
			ccp := witness.CosignedCheckpoint{
				Checkpoint: checkpoint.Checkpoint{
					TreeHead:  sth.TreeHead,
					Signature: sth.Signature,
					Origin:    sm.origin,
					KeyId:     sm.keyId,
				},
			}
			if table.withCosignature {
				ccp.Cosignatures = map[crypto.Hash]checkpoint.CosignatureLine{
					wKeyHash: {
						KeyName:     wKeyName,
						KeyId:       wKeyId,
						Cosignature: mustCosign(t, wSigner, &sth.TreeHead, origin),
					},
				}
			}
			return ccp
		})
		// Expect error only for signature failures
		if table.signErr {
			if err == nil {
				t.Errorf("%s: rotate succeeded, despite failing signer", table.desc)
			}
		} else if err != nil {
			t.Errorf("%s: rotate failed: %v", table.desc, err)
		} else {
			newSth := sm.SignedTreeHead()
			if !newSth.Verify(&lPub) {
				t.Errorf("%s: sth signature not valid", table.desc)
			}
			if newSth.TreeHead != nth {
				t.Errorf("%s: unexpected signed tree head after rotation, got size %d, expected %d", table.desc, newSth.Size, table.nextSize)
			}
			if storedSth != newSth {
				t.Errorf("%s: unexpected stored tree head after rotation, got size %d, expected %d", table.desc, storedSth.Size, table.nextSize)
			}
			newCth := sm.CosignedTreeHead()
			if newCth.SignedTreeHead != newSth {
				t.Errorf("%s: unexpected cth after rotation, got size %d, expected %d", table.desc, newCth.Size, table.nextSize)
			}
			ccp := sm.CosignedCheckpoint()
			if ccp.TreeHead != newSth.TreeHead || ccp.Signature != newSth.Signature {
				t.Errorf("%s: unexpected CheckPoint after rotation, got size %d, expected %d", table.desc, newCth.Size, table.nextSize)
			}
			if table.withCosignature {
				if len(newCth.Cosignatures) != 1 {
					t.Fatalf("%s: unexpected cth cosignature count, got %d, expected 1", table.desc, len(newCth.Cosignatures))
				}
				cs, ok := newCth.Cosignatures[wKeyHash]
				if !ok {
					t.Fatalf("%s: cth cosignature missing", table.desc)
				}
				if !cs.Verify(&wPub, origin, &newCth.TreeHead) {
					t.Errorf("%s: cth cosignature not valid", table.desc)
				}
				if cs.Timestamp != testWitnessTimestamp {
					t.Errorf("%s: cth cosignature timestamp not as expected, got %d", table.desc, cs.Timestamp)
				}
				if len(ccp.Cosignatures) != 1 {
					t.Fatalf("%s: unexpected Checkpoint cosignature count, got %d, expected 1", table.desc, len(newCth.Cosignatures))
				}
				csl, ok := ccp.Cosignatures[wKeyHash]
				if !ok {
					t.Fatalf("%s: Checkpoint cosignature missing", table.desc)
				}
				if !csl.Verify(&wPub, origin, &ccp.Checkpoint.TreeHead) {
					t.Errorf("%s: Checkpoint cosignature not valid", table.desc)
				}
				if csl.Timestamp != testWitnessTimestamp {
					t.Errorf("%s: Checkpoint cosignature timestamp not as expected, got %d", table.desc, cs.Timestamp)
				}
			} else {
				if len(newCth.Cosignatures) > 0 {
					t.Fatalf("%s: non-empty cth cosignature list, got size %d", table.desc, len(newCth.Cosignatures))
				}
				if len(ccp.Cosignatures) > 0 {
					t.Fatalf("%s: non-empty Checkpoint cosignature list, got size %d", table.desc, len(newCth.Cosignatures))
				}
			}
		}
	}
}

func mustKeyPair(t *testing.T) (crypto.Ed25519PublicKey, *crypto.Ed25519Signer) {
	t.Helper()
	pub, signer, err := crypto.NewEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pub, signer
}

func mustCosign(t *testing.T, s crypto.Signer, th *merkle.TreeHead, origin string) checkpoint.Cosignature {
	t.Helper()
	signature, err := checkpoint.Cosign(s, origin, th, testWitnessTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func mustSignTreehead(t *testing.T,
	signer crypto.Signer, size uint64) types.SignedTreeHead {
	t.Helper()
	sth, err := types.SignTreeHead(signer, &merkle.TreeHead{Size: size})
	if err != nil {
		t.Fatal(err)
	}
	return sth
}

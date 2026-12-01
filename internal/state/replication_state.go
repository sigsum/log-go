package state

import (
	"context"
	"fmt"
	"time"

	"sigsum.org/sigsum-go/v2/pkg/api"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/log"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
	"sigsum.org/sigsum-go/v2/pkg/requests"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

// Subset of the db/client interface.
type PrimaryTree interface {
	GetTreeHead(context.Context) (merkle.TreeHead, error)
	GetConsistencyProof(context.Context, *requests.ConsistencyProof) (types.ConsistencyProof, error)
}

type ReplicationState struct {
	// Timeout for interaction with primary and secondary.
	timeout      time.Duration
	primary      PrimaryTree
	secondaryPub crypto.Ed25519PublicKey
	secondary    api.Secondary
}

// Return the latest primary tree head with size at least minSize.
func (r ReplicationState) getPrimaryTreeHead(ctx context.Context, minSize uint64) (merkle.TreeHead, error) {
	primaryTreeHead, err := r.primary.GetTreeHead(ctx)
	if err != nil {
		return merkle.TreeHead{}, fmt.Errorf("get primary tree head: %w", err)
	}
	if primaryTreeHead.Size < minSize {
		return merkle.TreeHead{}, fmt.Errorf("primary is behind(!), %d < %d", primaryTreeHead.Size, minSize)
	}
	return primaryTreeHead, nil
}

// Return the latest secondary tree head with size at least minSize.
func (r ReplicationState) getSecondaryTreeHead(ctx context.Context, minSize uint64, maxSize uint64) (merkle.TreeHead, error) {
	sth, err := r.secondary.GetSecondaryTreeHead(ctx)
	if err != nil {
		return merkle.TreeHead{}, fmt.Errorf("failed fetching tree head from secondary: %w", err)
	}
	if !sth.Verify(&r.secondaryPub) {
		return merkle.TreeHead{}, fmt.Errorf("invalid signature on secondary's tree head")
	}
	if sth.Size > maxSize {
		return merkle.TreeHead{}, fmt.Errorf("secondary is ahead: %d > %d", sth.Size, maxSize)
	}
	if sth.Size < minSize {
		return merkle.TreeHead{}, fmt.Errorf("secondary is behind: %d < %d", sth.Size, minSize)
	}
	// Responsiblity of GetToCosignTreeHead to check signature, now we no longer need it.
	return sth.TreeHead, nil
}

// Check consistency
func (r ReplicationState) checkConsistency(ctx context.Context, old *merkle.TreeHead, new *merkle.TreeHead) error {
	if old.Size > new.Size {
		panic(fmt.Errorf("internal error old.Size (%d) > new.Size (%d)", old.Size, new.Size))
	}
	proof, err := r.primary.GetConsistencyProof(ctx, &requests.ConsistencyProof{
		OldSize: old.Size,
		NewSize: new.Size,
	})
	if err != nil {
		return fmt.Errorf("unable to get consistency proof from %d to %d: %w", old.Size, new.Size, err)
	}
	return proof.Verify(old, new)
}

// Identifies the latest tree head replicated by the secondary, and
// with size >= minSize, or fails if priamry or secondary is in a bad
// or too old state.
func (r ReplicationState) ReplicatedTreeHead(ctx context.Context, minSize uint64) (merkle.TreeHead, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	primaryTreeHead, err := r.getPrimaryTreeHead(ctx, minSize)
	if err != nil {
		return merkle.TreeHead{}, err
	}
	if primaryTreeHead.Size == minSize || r.secondary == nil {
		return primaryTreeHead, nil
	}

	secTreeHead, err := r.getSecondaryTreeHead(ctx, minSize, primaryTreeHead.Size)
	if err != nil {
		return merkle.TreeHead{}, fmt.Errorf("failed fetching tree head from secondary: %w", err)
	}

	if err := r.checkConsistency(ctx, &secTreeHead, &primaryTreeHead); err != nil {
		return merkle.TreeHead{}, err
	}
	log.Debug("using latest tree head from secondary: size %d", secTreeHead.Size)
	return secTreeHead, nil
}

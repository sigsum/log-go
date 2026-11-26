package state

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"sigsum.org/log-go/internal/witness"

	"sigsum.org/sigsum-go/v2/pkg/api"
	"sigsum.org/sigsum-go/v2/pkg/checkpoint"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/log"
	"sigsum.org/sigsum-go/v2/pkg/merkle"
	"sigsum.org/sigsum-go/v2/pkg/policy"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

// StateManagerSingle implements a single-instance StateManagerPrimary for primary nodes
type StateManagerSingle struct {
	signer           crypto.Signer
	publicKey        crypto.Ed25519PublicKey
	storeSth         func(sth *types.SignedTreeHead) error
	replicationState ReplicationState

	// Lock-protected access to tree heads. All endpoints are readers.
	sync.RWMutex
	signedTreeHead     types.SignedTreeHead
	cosignedCheckpoint witness.CosignedCheckpoint
}

// NewStateManagerSingle() sets up a new state manager, in particular its
// signedTreeHead.  An optional secondary node can be used to ensure that
// a newer primary tree is not signed unless it has been replicated.
func NewStateManagerSingle(primary PrimaryTree, signer crypto.Signer, timeout time.Duration,
	secondary api.Secondary, secondaryPub *crypto.Ed25519PublicKey, sthFileName string) (*StateManagerSingle, error) {
	publicKey, ok := signer.Public().(*crypto.Ed25519PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type: %T", signer.Public())
	}
	sthFile := sthFile{name: sthFileName}
	startupMode, err := sthFile.Startup()
	if err != nil {
		return nil, err
	}

	var sth types.SignedTreeHead
	switch startupMode {
	case StartupSaved:
		sth, err = sthFile.Load(publicKey)
		if err != nil {
			return nil, err
		}
	case StartupEmpty:
		th := merkle.TreeHead{RootHash: crypto.HashBytes([]byte(""))}
		sth, err = types.SignTreeHead(signer, &th)
		if err != nil {
			return nil, err
		}
		if err := sthFile.Create(&sth); err != nil {
			return nil, err
		}
	case StartupLocalTree:
		th, err := primary.GetTreeHead(context.Background())
		if err != nil {
			return nil, err
		}
		sth, err = types.SignTreeHead(signer, &th)
		if err != nil {
			return nil, err
		}
		if err := sthFile.Create(&sth); err != nil {
			return nil, err
		}
	default:
		panic(fmt.Sprintf("internal error, unknown startup mode %d", startupMode))
	}
	return &StateManagerSingle{
		signer:    signer,
		publicKey: *publicKey,
		storeSth:  sthFile.Store,
		replicationState: ReplicationState{
			primary:      primary,
			secondary:    secondary,
			secondaryPub: *secondaryPub,
			timeout:      timeout,
		},
		// No cosignatures available at startup.
		signedTreeHead: sth,
	}, nil
}

func (sm *StateManagerSingle) SignedTreeHead() types.SignedTreeHead {
	sm.RLock()
	defer sm.RUnlock()
	return sm.signedTreeHead
}

func (sm *StateManagerSingle) CosignedTreeHead() types.CosignedTreeHead {
	cosignedCheckpoint := sm.CosignedCheckpoint()
	cth := types.CosignedTreeHead{
		TreeHead:     cosignedCheckpoint.TreeHead,
		Signature:    cosignedCheckpoint.Signature,
		Cosignatures: make(map[crypto.Hash]checkpoint.Cosignature),
	}
	for keyHash, csl := range cosignedCheckpoint.Cosignatures {
		// TODO when we have other cosignature types, then this shall
		// collect only Ed25519Signature
		cth.Cosignatures[keyHash] = csl.Cosignature
	}
	return cth
}

func (sm *StateManagerSingle) CosignedCheckpoint() witness.CosignedCheckpoint {
	sm.RLock()
	defer sm.RUnlock()
	return sm.cosignedCheckpoint
}

func (sm *StateManagerSingle) Run(ctx context.Context, p *policy.Policy, interval time.Duration, metrics witness.WitnessMetrics, httpClient *http.Client) {
	var witnesses []policy.Entity
	var quorum witness.QuorumPredicate
	if p != nil {
		witnesses = p.GetWitnessesWithUrl()
		quorum = newQuorumFunc(p)
	}
	collector := witness.NewCosignatureCollector(&sm.publicKey, witnesses,
		sm.replicationState.primary.GetConsistencyProof, metrics, quorum, httpClient)

	for ctx.Err() == nil {
		rotateCtx, _ := context.WithTimeout(ctx, interval)

		currentTH := sm.SignedTreeHead().TreeHead
		nextTH, err := sm.replicationState.ReplicatedTreeHead(
			rotateCtx, currentTH.Size)
		if err != nil {
			log.Error("no new replicated tree head: %v", err)
			nextTH = currentTH
		}

		if err := sm.rotate(rotateCtx, &nextTH, collector.GetCosignatures); err != nil {
			log.Warning("failed rotating tree head: %v", err)
		}
		// Waits until end of interval
		<-rotateCtx.Done()
	}
}

func (sm *StateManagerSingle) rotate(ctx context.Context, nextTH *merkle.TreeHead,
	getCosignatures func(context.Context, *types.SignedTreeHead) map[crypto.Hash]checkpoint.CosignatureLine) error {
	nextSTH, err := sm.signTreeHead(nextTH)
	if err != nil {
		return err
	}

	// Blocks (with no locks held), potentially until context times out.
	cosignatures := getCosignatures(ctx, &nextSTH)

	sm.Lock()
	defer sm.Unlock()

	log.Debug("rotating cosigned checkpoint: previous size %d, new size %d, cosignature count %d", sm.signedTreeHead.Size, nextSTH.Size, len(cosignatures))
	logOrigin := types.SigsumCheckpointOrigin(&sm.publicKey)
	sm.cosignedCheckpoint = witness.CosignedCheckpoint{
		Checkpoint: checkpoint.Checkpoint{
			TreeHead:  nextSTH.TreeHead,
			Origin:    logOrigin,
			Signature: nextSTH.Signature,
			KeyId:     checkpoint.NewLogKeyId(logOrigin, (*crypto.Ed25519PublicKey)(sm.publicKey[:])),
		},
		Cosignatures: cosignatures,
	}
	return nil
}

func newQuorumFunc(p *policy.Policy) witness.QuorumPredicate {
	if p.ProcessQuorum(cosignatureQuorumProcessor{}) {
		return nil // quorum none
	}
	return func(cosignatures map[crypto.Hash]checkpoint.CosignatureLine) bool {
		processor := cosignatureQuorumProcessor{present: cosignatures}
		return p.ProcessQuorum(processor)
	}
}

// Implements policy.Processor[bool]
type cosignatureQuorumProcessor struct {
	present map[crypto.Hash]checkpoint.CosignatureLine
}

func (p cosignatureQuorumProcessor) ProcessWitness(kh crypto.Hash) bool {
	_, ok := p.present[kh]
	return ok
}

func (cosignatureQuorumProcessor) ProcessGroup(k int, members []bool) bool {
	c := 0
	for _, m := range members {
		if m {
			c++
		}
	}
	return c >= k
}

func (sm *StateManagerSingle) signTreeHead(nextTH *merkle.TreeHead) (types.SignedTreeHead, error) {
	nextSTH, err := types.SignTreeHead(sm.signer, nextTH)
	if err != nil {
		return types.SignedTreeHead{}, fmt.Errorf("sign tree head: %v", err)
	}

	if err := sm.storeSth(&nextSTH); err != nil {
		return types.SignedTreeHead{}, err
	}

	sm.Lock()
	defer sm.Unlock()
	log.Debug("rotating signed tree head: previous size %d, new size %d", sm.signedTreeHead.Size, nextSTH.Size)
	if nextSTH.Size < sm.signedTreeHead.Size {
		return types.SignedTreeHead{}, fmt.Errorf("internal error, attempting to truncate signed tree head")
	}
	sm.signedTreeHead = nextSTH
	return nextSTH, nil
}

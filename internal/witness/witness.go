package witness

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"sigsum.org/sigsum-go/v2/pkg/api"
	"sigsum.org/sigsum-go/v2/pkg/checkpoint"
	"sigsum.org/sigsum-go/v2/pkg/client"
	"sigsum.org/sigsum-go/v2/pkg/crypto"
	"sigsum.org/sigsum-go/v2/pkg/log"
	"sigsum.org/sigsum-go/v2/pkg/policy"
	"sigsum.org/sigsum-go/v2/pkg/requests"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

type CosignedCheckpoint struct {
	checkpoint.Checkpoint
	Cosignatures map[crypto.Hash]checkpoint.CosignatureLine
}

func (ccp *CosignedCheckpoint) ToASCII(w io.Writer) error {
	if err := ccp.Checkpoint.ToASCII(w); err != nil {
		return err
	}
	for _, cs := range ccp.Cosignatures {
		if err := cs.ToASCII(w); err != nil {
			return err
		}
	}
	return nil
}

// WitnessMetrics collects /add-checkpoint outcomes.
type WitnessMetrics interface {
	RecordCheckpointRequest(witnessID string, retried bool, err error, elapsed time.Duration)
	RecordQuorum(haveQuorum bool, d time.Duration)
}

type noMetrics struct{}

func (_ noMetrics) RecordCheckpointRequest(_ string, _ bool, _ error, _ time.Duration) {}
func (_ noMetrics) RecordQuorum(_ bool, _ time.Duration)                               {}

type GetConsistencyProofFunc func(ctx context.Context, req *requests.ConsistencyProof) (types.ConsistencyProof, error)
type QuorumPredicate func(cosignatures map[crypto.Hash]checkpoint.CosignatureLine) bool

// Not concurrency safe, due to updates of prevSize.
type witness struct {
	client   api.Witness
	entity   policy.Entity
	keyHash  crypto.Hash
	prevSize uint64
	// Error from previous attempt.
	prevError error
}

func newWitness(w *policy.Entity, httpClient *http.Client) *witness {
	return &witness{
		client:   client.New(client.Config{URL: w.URL, UserAgent: "Sigsum log-go server", HTTPClient: httpClient}),
		entity:   *w,
		keyHash:  crypto.HashBytes(w.PublicKey[:]),
		prevSize: 0,
	}
}

// Pack key hash and cosignature together, so they can be sent over a channel.
type cosignatureItem struct {
	keyHash crypto.Hash
	csl     checkpoint.CosignatureLine
	retried bool          // true if a 409 retry occurred
	latency time.Duration // time to collect cosignature (including up to one 409 retry)
}

func (w *witness) getCosignature(ctx context.Context, cp *checkpoint.Checkpoint, getConsistencyProof GetConsistencyProofFunc) (cosignatureItem, error) {
	freshOldSize := false
	for {
		proof, err := getConsistencyProof(ctx, &requests.ConsistencyProof{
			OldSize: w.prevSize,
			NewSize: cp.TreeHead.Size,
		})
		if err != nil {
			return cosignatureItem{retried: freshOldSize}, err
		}
		signatures, err := w.client.AddCheckpoint(ctx, requests.AddCheckpoint{
			OldSize:    w.prevSize,
			Proof:      proof,
			Checkpoint: *cp,
		})
		if err == nil {
			csl, err := verifyCheckpointCosignatureByKey(cp, signatures, &w.entity.PublicKey)
			if err != nil {
				return cosignatureItem{retried: freshOldSize}, err
			}
			w.prevSize = cp.Size
			return cosignatureItem{keyHash: w.keyHash, csl: csl, retried: freshOldSize}, nil
		}
		// Retry only once.
		if freshOldSize {
			return cosignatureItem{retried: true}, err
		}
		if oldSize, ok := api.ErrorConflictOldSize(err); ok {
			w.prevSize = oldSize
			freshOldSize = true
		} else {
			return cosignatureItem{}, err
		}
	}
}

func verifyCheckpointCosignatureByKey(cp *checkpoint.Checkpoint, signatures []checkpoint.CosignatureLine, publicKey *crypto.Ed25519PublicKey) (checkpoint.CosignatureLine, error) {
	for _, signature := range signatures {
		if keyId := checkpoint.NewWitnessKeyId(signature.KeyName, publicKey); signature.KeyId != keyId {
			continue
		}
		if !cp.VerifyCosignature(publicKey, &signature.Cosignature) {
			return checkpoint.CosignatureLine{}, fmt.Errorf("cosignature not valid")
		}
		return signature, nil
	}
	return checkpoint.CosignatureLine{}, fmt.Errorf("no cosignature for given key")

}

type CosignatureCollector struct {
	origin              string
	keyId               checkpoint.KeyId
	getConsistencyProof GetConsistencyProofFunc
	witnesses           []*witness
	quorum              QuorumPredicate
	metrics             WitnessMetrics
}

func NewCosignatureCollector(logPublicKey *crypto.Ed25519PublicKey, witnesses []policy.Entity,
	getConsistencyProof GetConsistencyProofFunc, metrics WitnessMetrics, quorum QuorumPredicate, httpClient *http.Client) *CosignatureCollector {
	origin := types.SigsumCheckpointOrigin(logPublicKey)
	if metrics == nil {
		metrics = noMetrics{}
	}

	collector := CosignatureCollector{
		origin:              origin,
		keyId:               checkpoint.NewLogKeyId(origin, logPublicKey),
		getConsistencyProof: getConsistencyProof,
		quorum:              quorum,
		metrics:             metrics,
	}
	for _, w := range witnesses {
		collector.witnesses = append(collector.witnesses,
			newWitness(&w, httpClient))
	}
	return &collector
}

// Queries all witnesses in parallel, blocks until we have result or error from each of them.
// Must not be concurrently called.
func (c *CosignatureCollector) GetCosignatures(ctx context.Context, sth *types.SignedTreeHead) CosignedCheckpoint {
	cp := checkpoint.Checkpoint{
		TreeHead:  sth.TreeHead,
		Signature: sth.Signature,
		Origin:    c.origin,
		KeyId:     c.keyId,
	}

	wg := sync.WaitGroup{}

	ch := make(chan cosignatureItem)

	// Query witnesses in parallel
	for i, w := range c.witnesses {
		wg.Add(1)
		go func(i int, w *witness) {
			start := time.Now()
			cs, err := w.getCosignature(ctx, &cp, c.getConsistencyProof)
			cs.latency = time.Since(start)
			c.metrics.RecordCheckpointRequest(w.entity.URL, cs.retried, err, cs.latency)
			// On logging of errors: api.ErrorStatusCode
			// returns the explicitly associated status
			// code, if any, otherwise 500. To reduce
			// amount of logging at INFO level, log only
			// errors when there's a change of status
			// code. Repeated errors are deemed less
			// interesting, and logged at DEBUG level.
			if err != nil {
				if w.prevError == nil || (api.ErrorStatusCode(err) != api.ErrorStatusCode(w.prevError)) {
					log.Info("querying witness %q failed: %v", w.entity.URL, err)
				} else {
					log.Debug("querying witness %q failed: %v", w.entity.URL, err)
				}
			} else {
				if w.prevError != nil {
					log.Info("querying witness %q succeeded, previous attempt failed: %v", w.entity.URL, w.prevError)
				}
				ch <- cs
			}
			w.prevError = err
			wg.Done()
		}(i, w)
	}
	go func() { wg.Wait(); close(ch) }()

	cosignatures := make(map[crypto.Hash]checkpoint.CosignatureLine)
	recordQuorum := c.quorum != nil
	for i := range ch {
		// TODO: Check that cosignature timestamp is reasonable?
		cosignatures[i.keyHash] = i.csl
		if recordQuorum && c.quorum(cosignatures) {
			c.metrics.RecordQuorum(true, i.latency)
			recordQuorum = false
		}
	}
	if recordQuorum {
		c.metrics.RecordQuorum(false, 0)
	}
	return CosignedCheckpoint{
		Checkpoint:   cp,
		Cosignatures: cosignatures,
	}
}

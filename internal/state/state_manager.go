package state

import (
	"context"
	"net/http"
	"time"

	"sigsum.org/log-go/internal/witness"
	"sigsum.org/sigsum-go/v2/pkg/checkpoint"
	"sigsum.org/sigsum-go/v2/pkg/policy"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

// StateManager coordinates access to a nodes tree heads and (co)signatures.
type StateManager interface {
	// Treehead that we have committed to publishing, i.e.,
	// properly replicated, and distributed to witnesses.
	SignedTreeHead() types.SignedTreeHead
	// Currently published tree.
	CosignedTreeHead() types.CosignedTreeHead
	Checkpoint() checkpoint.Checkpoint

	// Run periodically rotates the node's tree heads and queries witnesses.
	Run(context.Context, *policy.Policy, time.Duration, witness.WitnessMetrics, *http.Client)
}

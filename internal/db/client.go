package db

import (
	"context"
	"errors"

	"sigsum.org/sigsum-go/v2/pkg/merkle"
	"sigsum.org/sigsum-go/v2/pkg/requests"
	"sigsum.org/sigsum-go/v2/pkg/types"
)

type AddLeafStatus struct {
	AlreadyExists bool
	IsSequenced   bool
}

var ErrNotIncluded = errors.New("not included")

// Client is an interface that interacts with a log's database backend
type Client interface {
	AddLeaf(context.Context, *types.Leaf, uint64) (AddLeafStatus, error)
	AddSequencedLeaves(ctx context.Context, leaves []types.Leaf, index int64) error
	GetTreeHead(context.Context) (merkle.TreeHead, error)
	GetConsistencyProof(context.Context, *requests.ConsistencyProof) (types.ConsistencyProof, error)
	GetInclusionProof(context.Context, *requests.InclusionProof) (types.InclusionProof, error)
	GetLeaves(context.Context, *requests.Leaves) ([]types.Leaf, error)
}

package domain

import "time"

// DomainValidation binds a challenge and its immutable result to an account.
// Multiple proofs may overlap. A new challenge never replaces a usable proof.
type DomainValidation struct {
	ID, OwnerID, AgentID, Domain string
	Challenge                    Challenge
	ExpiresAt                    time.Time
	ValidatedAt, ReusableUntil   time.Time
	Invalidated                  bool
}

func (v *DomainValidation) Reusable(now time.Time) bool {
	return v != nil && !v.Invalidated && !v.ValidatedAt.IsZero() && !now.Before(v.ValidatedAt) && now.Before(v.ReusableUntil)
}

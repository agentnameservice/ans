package domain

import "time"

// HostValidation binds a challenge and its immutable result to an account.
// Multiple proofs may overlap. A new challenge never replaces a usable proof.
type HostValidation struct {
	ID, OwnerID, AgentID, Domain string
	Challenge                    Challenge
	ExpiresAt                    time.Time
	ValidatedAt, ReusableUntil   time.Time
	Invalidated                  bool
}

func (v *HostValidation) Reusable(now time.Time) bool {
	return v != nil && !v.Invalidated && !v.ValidatedAt.IsZero() && !now.Before(v.ValidatedAt) && now.Before(v.ReusableUntil)
}

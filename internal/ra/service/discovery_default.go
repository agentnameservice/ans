package service

import (
	"errors"

	"github.com/agentnameservice/ans/internal/adapter/discovery/ans"
	"github.com/agentnameservice/ans/internal/adapter/discovery/registry"
	"github.com/agentnameservice/ans/internal/port"
)

// NewDefaultProfileRegistry emits TXT before SVCB and uses the same public
// log for the badge in both discovery profiles.
func NewDefaultProfileRegistry(tlPublicBaseURL string) (port.ProfileRegistry, error) {
	if tlPublicBaseURL == "" {
		return nil, errors.New("the public transparency log URL is required for badge records")
	}
	return registry.New(
		ans.NewTXTProfile(tlPublicBaseURL),
		ans.NewDNSAIDProfile(tlPublicBaseURL),
	)
}

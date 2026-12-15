# ACME owner isolation and upgrade

## Owner-scoped ACME orders

The RA stores persistent ACME accounts under `owners/<SHA256(ownerID)>`. Account
selection is separate from the single-account ACME client. Create and finalize
both require the authenticated owner; middleware/decorators must preserve it.
Account private keys remain on the RA, separate from user certificate keys.

An older shared-account order cannot resume under an owner account.
Before switching account models, finish it or cancel it where supported.
`409 CERT_ORDER_UPGRADE_REQUIRED` means the order needs replacement.
A registration with no persisted certificate order returns
`422 ACME_CHALLENGE_MISSING`. Cancel an affected pending renewal and
submit a new one. For a registration, cancel the request or let it expire.
Versioned names remain assigned, including after cancellation.

Let's Encrypt production permits 10 new accounts per source IP per 3 hours,
with one replenished every 18 minutes and no override. Separate accounts do
not avoid registered-domain or exact-identifier-set certificate limits. See
https://letsencrypt.org/docs/rate-limits/. This can constrain onboarding from
a shared egress IP even though existing owner accounts continue working.

Provider HTTP 429/503 responses become 503 `CERT_PROVIDER_THROTTLED` with a
validated `Retry-After` header when available. Honor that hint, preserve account
keys and pending orders, and do not retry in a tight loop.

## Refresh domain proof

Owner detail reports `domainValidation` when available. At this RA the
same account can reuse proof from verification until, but excluding,
`reusableUntil`, at most 30 days later. DNS-01 covers the verified name
and descendants by whole labels, excluding public suffixes. HTTP-01
covers only the exact host. Rereading or retrying never extends the
window. Earlier invalidation takes effect immediately.

On `409 DOMAIN_VALIDATION_REQUIRED`, authenticate as the same owner and
use `details.validationUrl` on the RA. For a registration on
`chat.example.com`, the following requests authorize its DNS ancestor.

1. Send `POST /v2/ans/agents/{agentId}/domain-validation` with
   `{"domain":"example.com","method":"DNS_01"}`. Omitting the body
   requests DNS-01 on the agent host.
2. Publish `challenge.dnsRecord` exactly as returned. For `HTTP_01`,
   serve the returned key authorization or token at `challenge.httpPath`
   on the agent host. The independent challenge expires after 24 hours.
3. Send `POST /v2/ans/agents/{agentId}/verify-acme` with
   `{"validationId":"<returned ID>"}`. Check the returned scope and
   deadline. A failed check leaves earlier unexpired proof intact.
4. Retry the intended operation. Completing an independent challenge
   only records proof. Continue to use the bodyless `verify-acme` request
   for a pending registration's own order. Follow the server renewal's
   `/certificates/server/renewal/verify-acme` instructions separately.

Both issued and imported certificates require owner proof. A CA can
still require its own challenge. Proof expiry does not change public
status, certificate validity or the lifetime of a status token.

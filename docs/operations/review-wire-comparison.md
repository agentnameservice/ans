# Registration errors and readiness

The [management API](../../spec/api-spec-v2.yaml) uses an RFC 7807 problem
body with `type`, `title`, `status` and optional `code`, `detail` and
`details`. Branch on the status and code. Keep retry decisions independent
of the human-readable message.

| Response | Client action |
| --- | --- |
| `409 DOMAIN_VALIDATION_REQUIRED` | Use `details.validationUrl` to [refresh owner proof](acme-owner-upgrade.md#refresh-domain-proof), then retry the intended operation. |
| `409 CERT_ORDER_UPGRADE_REQUIRED` | Replace the legacy shared-account order. |
| `409 CERTIFICATES_CHANGED` | Retry revocation against the latest bindings. |
| `409 SNAPSHOT_REQUIRED` | Restore missing signed evidence before retrying the credential change. |
| `503 CERT_PROVIDER_THROTTLED` | Honor `Retry-After` when present and retain the same order. |
| `503 TL_UNAVAILABLE` | Retry activation using the same registration ID. |

Check `GET /v2/admin/ready` privately. The TL returns `{"status":"ready"}`
on success and HTTP 503 with `{"status":"not_ready"}` when its index is
unavailable. Monitor [outbox delivery](revocation-delivery.md) separately.
See [TL acceptance](tl-feedback-contract.md) for ingest conflicts.

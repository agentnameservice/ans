package sqlitefinder

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jmoiron/sqlx"

	"github.com/agentnameservice/ans/internal/finder/index"
	"github.com/agentnameservice/ans/internal/finder/project"
)

// Apply commits one feed page atomically. An active projection replaces
// the endpoint set for a name. Revocation and deprecation permanently
// suppress only the matching registration, even across a cursor replay.
func (s *Store) Apply(ctx context.Context, entries []project.ProjectedEntry) (index.ApplyReport, error) {
	var report index.ApplyReport
	if len(entries) == 0 {
		return report, nil
	}
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return report, fmt.Errorf("sqlitefinder: begin apply tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	for _, grp := range groupByEvent(entries) {
		switch grp.lifecycle {
		case project.LifecycleActive:
			if err := replaceActiveSet(ctx, tx, grp); err != nil {
				return index.ApplyReport{}, err
			}
		case project.LifecycleRevoked, project.LifecycleDeprecated:
			pe := grp.entries[0]
			backdated, err := applyTombstone(ctx, tx, pe)
			if err != nil {
				return index.ApplyReport{}, err
			}
			if backdated {
				report.BackdatedTombstones = append(report.BackdatedTombstones, index.BackdatedTombstone{
					AnsName:   pe.AnsName,
					LogID:     pe.LogID,
					CreatedAt: pe.CreatedAt,
				})
			}
		default:
			// The projection layer only ever emits these three lifecycles;
			// an unknown one is a programming error, not a data condition.
			return index.ApplyReport{}, fmt.Errorf("sqlitefinder: unknown lifecycle %q", grp.lifecycle)
		}
	}

	if err := tx.Commit(); err != nil {
		return index.ApplyReport{}, fmt.Errorf("sqlitefinder: commit apply: %w", err)
	}
	committed = true
	return report, nil
}

// eventGroup is the set of projected entries from a single event: they
// share ansName, lifecycle, logId, and createdAt and differ only by the
// endpoint (type, url). For a tombstone the group holds exactly one
// entry.
type eventGroup struct {
	ansName   string
	lifecycle project.Lifecycle
	entries   []project.ProjectedEntry
}

// groupByEvent splits a page into per-event groups, preserving input
// order so a register-then-renew for the same ansName in one page applies
// in sequence (the later event's row set wins). Grouping is keyed by
// (ansName, logId, lifecycle): one feed event maps to one logId, so this
// is one group per event.
func groupByEvent(entries []project.ProjectedEntry) []eventGroup {
	var groups []eventGroup
	idx := make(map[string]int)
	for _, pe := range entries {
		key := pe.AnsName + "\x00" + pe.LogID + "\x00" + string(pe.Lifecycle)
		if i, ok := idx[key]; ok {
			groups[i].entries = append(groups[i].entries, pe)
			continue
		}
		idx[key] = len(groups)
		groups = append(groups, eventGroup{
			ansName:   pe.AnsName,
			lifecycle: pe.Lifecycle,
			entries:   []project.ProjectedEntry{pe},
		})
	}
	return groups
}

// A new holder of a versionless name can have the same timestamp as
// the previous holder's revocation. Only their registration IDs differ.
func replaceActiveSet(ctx context.Context, tx *sqlx.Tx, grp eventGroup) error {
	var suppressed bool
	if err := tx.GetContext(ctx, &suppressed,
		`SELECT EXISTS(SELECT 1 FROM finder_tombstones WHERE agent_id = ? AND ans_name = ?)`,
		grp.entries[0].AgentID, grp.ansName); err != nil {
		return fmt.Errorf("sqlitefinder: check registration tombstone: %w", err)
	}
	if suppressed {
		return nil
	}
	if err := deleteAllForAnsName(ctx, tx, grp.ansName); err != nil {
		return err
	}
	for _, pe := range dedupByTypeURL(grp.entries) {
		if err := insertActiveRow(ctx, tx, pe); err != nil {
			return err
		}
	}
	return nil
}

// dedupByTypeURL collapses entries that share a (type, url) key, keeping
// the LAST occurrence (last-write-wins). One event can legitimately
// project two entries with the same (type, url): two endpoints of the
// same protocol that both omit metaDataUrl resolve to the identical
// well-known fallback URL, which the projection layer treats as
// contract-legal. Inserting both would violate UNIQUE(ans_name,type,url)
// and fail the whole page — wedging ingestion on a valid registration —
// so the duplicate is folded here, matching the old per-entry
// delete-then-insert that tolerated it as last-write-wins. The surviving
// order follows the first appearance of each key, preserving the
// projection layer's deterministic (identifier, type, url) ordering.
func dedupByTypeURL(entries []project.ProjectedEntry) []project.ProjectedEntry {
	type key struct{ typ, url string }
	pos := make(map[key]int, len(entries))
	out := make([]project.ProjectedEntry, 0, len(entries))
	for _, pe := range entries {
		k := key{pe.Entry.Type, pe.Entry.URL}
		if i, ok := pos[k]; ok {
			out[i] = pe // last-write-wins, in place to keep first-seen order
			continue
		}
		pos[k] = len(out)
		out = append(out, pe)
	}
	return out
}

// deleteAllForAnsName removes every row for an ansName along with each
// row's FTS and side-table rows. Used by the Active replace path so a
// renewal that drops or changes an endpoint does not leave the old row
// behind.
func deleteAllForAnsName(ctx context.Context, tx *sqlx.Tx, ansName string) error {
	var rowids []int64
	if err := tx.SelectContext(ctx, &rowids, `SELECT id FROM finder_entries WHERE ans_name = ?`, ansName); err != nil {
		return fmt.Errorf("sqlitefinder: select rowids: %w", err)
	}
	for _, rowid := range rowids {
		if err := clearSideAndFTS(ctx, tx, rowid); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM finder_entries WHERE ans_name = ?`, ansName); err != nil {
		return fmt.Errorf("sqlitefinder: delete rows for ansName: %w", err)
	}
	return nil
}

// insertActiveRow inserts one Active projected entry plus its side-tables
// and FTS row. The caller has already cleared the ansName's prior rows.
func insertActiveRow(ctx context.Context, tx *sqlx.Tx, pe project.ProjectedEntry) error {
	entryJSON, err := json.Marshal(pe.Entry)
	if err != nil {
		return fmt.Errorf("sqlitefinder: marshal entry: %w", err)
	}

	publisher := publisherFromURN(pe.Entry.Identifier)
	res, err := tx.ExecContext(ctx, `
        INSERT INTO finder_entries (
            ans_name, type, url, identifier, publisher, agent_id, log_id,
            display_name, description, version, updated_at,
            lifecycle, created_at, expires_at, entry_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		pe.AnsName, pe.Entry.Type, pe.Entry.URL, pe.Entry.Identifier,
		publisher, pe.AgentID, pe.LogID,
		pe.Entry.DisplayName, pe.Entry.Description, pe.Entry.Version, pe.Entry.UpdatedAt,
		string(project.LifecycleActive), pe.CreatedAt, pe.ExpiresAt, string(entryJSON),
	)
	if err != nil {
		return fmt.Errorf("sqlitefinder: insert entry: %w", err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("sqlitefinder: entry rowid: %w", err)
	}

	if err := insertSideValues(ctx, tx, "finder_entry_tags", rowid, pe.Entry.Tags); err != nil {
		return err
	}
	if err := insertSideValues(ctx, tx, "finder_entry_capabilities", rowid, pe.Entry.Capabilities); err != nil {
		return err
	}
	if err := insertSideValues(ctx, tx, "finder_entry_attestation_types", rowid, attestationTypes(pe.Entry)); err != nil {
		return err
	}
	return insertFTS(ctx, tx, rowid, pe.Entry, publisher)
}

// A clock step-back warrants a warning but cannot undo revocation.
func applyTombstone(ctx context.Context, tx *sqlx.Tx, pe project.ProjectedEntry) (bool, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO finder_tombstones(agent_id, ans_name)
		VALUES(?, ?) ON CONFLICT DO NOTHING`, pe.AgentID, pe.AnsName); err != nil {
		return false, fmt.Errorf("sqlitefinder: record registration tombstone: %w", err)
	}
	var rows []struct {
		ID        int64  `db:"id"`
		CreatedAt string `db:"created_at"`
	}
	if err := tx.SelectContext(ctx, &rows, `SELECT id, created_at FROM finder_entries
		WHERE ans_name = ? AND agent_id = ? AND lifecycle = 'ACTIVE'`, pe.AnsName, pe.AgentID); err != nil {
		return false, fmt.Errorf("sqlitefinder: find registration entries: %w", err)
	}
	var backdated bool
	for _, row := range rows {
		backdated = backdated || row.CreatedAt > pe.CreatedAt
		if err := clearSideAndFTS(ctx, tx, row.ID); err != nil {
			return false, err
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE finder_entries
		SET lifecycle = ?, log_id = ?, created_at = ?, display_name = '', description = ''
		WHERE ans_name = ? AND agent_id = ? AND lifecycle = 'ACTIVE'`,
		string(pe.Lifecycle), pe.LogID, pe.CreatedAt, pe.AnsName, pe.AgentID)
	if err != nil {
		return false, fmt.Errorf("sqlitefinder: apply tombstone: %w", err)
	}
	return backdated, nil
}

// clearSideAndFTS removes a row's FTS entry and its side-table rows
// without deleting the base row (used by tombstone suppression, which
// keeps the base row but blanks its searchable content, and by the
// delete-all path before the base rows are dropped).
func clearSideAndFTS(ctx context.Context, tx *sqlx.Tx, rowid int64) error {
	if err := deleteFTS(ctx, tx, rowid); err != nil {
		return err
	}
	for _, table := range []string{
		"finder_entry_tags",
		"finder_entry_capabilities",
		"finder_entry_attestation_types",
	} {
		if _, err := tx.ExecContext(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE entry_rowid = ?`, table), rowid); err != nil {
			return fmt.Errorf("sqlitefinder: clear %s: %w", table, err)
		}
	}
	return nil
}

// insertSideValues writes the normalized rows for one multi-valued field.
// Empty input is a no-op.
func insertSideValues(ctx context.Context, tx *sqlx.Tx, table string, rowid int64, values []string) error {
	for _, v := range values {
		if _, err := tx.ExecContext(ctx,
			fmt.Sprintf(`INSERT INTO %s (entry_rowid, value) VALUES (?, ?)`, table),
			rowid, v); err != nil {
			return fmt.Errorf("sqlitefinder: insert %s: %w", table, err)
		}
	}
	return nil
}

// insertFTS writes the FTS row for an entry, flattening capabilities and
// tags into space-joined text columns the tokenizer can index. publisher
// is the URN <publisher> segment (the agent's host); indexing it lets
// free-text queries match host words — unicode61 splits on ".", so
// translator.example.com matches the token "translator".
func insertFTS(ctx context.Context, tx *sqlx.Tx, rowid int64, e project.Entry, publisher string) error {
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO finder_entries_fts (rowid, display_name, description, capabilities_text, tags_text, publisher)
        VALUES (?,?,?,?,?,?)`,
		rowid, e.DisplayName, e.Description,
		strings.Join(e.Capabilities, " "), strings.Join(e.Tags, " "), publisher); err != nil {
		return fmt.Errorf("sqlitefinder: insert fts: %w", err)
	}
	return nil
}

// deleteFTS removes an entry's FTS row. A standalone (non-external-
// content) FTS5 table supports a plain row delete by rowid, so there is
// no need for the external-content 'delete' command protocol (which
// requires re-supplying the indexed column values and which modernc's
// FTS5 rejects). Deleting an absent rowid is a harmless no-op.
func deleteFTS(ctx context.Context, tx *sqlx.Tx, rowid int64) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM finder_entries_fts WHERE rowid = ?`, rowid); err != nil {
		return fmt.Errorf("sqlitefinder: delete fts: %w", err)
	}
	return nil
}

// attestationTypes collects the attestation type tokens from an entry's
// trust manifest for the attestation-type filter/facet dimension.
func attestationTypes(e project.Entry) []string {
	if e.TrustManifest == nil {
		return nil
	}
	out := make([]string, 0, len(e.TrustManifest.Attestations))
	for _, a := range e.TrustManifest.Attestations {
		if a.Type != "" {
			out = append(out, a.Type)
		}
	}
	return out
}

// publisherFromURN extracts the <publisher> segment from a Finder URN
// (urn:air:<publisher>:agents:<label>). It returns "" for any string that
// is not a Finder URN, which keeps a tombstone with no identifier (or a
// malformed one) from acquiring a spurious publisher.
func publisherFromURN(urn string) string {
	const prefix = "urn:air:"
	if !strings.HasPrefix(urn, prefix) {
		return ""
	}
	rest := urn[len(prefix):]
	idx := strings.IndexByte(rest, ':')
	if idx <= 0 {
		return ""
	}
	return rest[:idx]
}

package guard

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

type controlPayload struct{ captured *[]byte }

func (p controlPayload) Match(value driver.Value) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	*p.captured = []byte(s)
	return true
}

func TestSQLTaintLineageSurvivesPersistenceWithoutAdminDisclosure(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	store := NewStore(db)
	ctx := context.Background()
	v := ViewRequest([]byte(`{"messages":[{"role":"user","content":"rejected request"}]}`))
	c := Control{ID: "taint-db", Kind: "taint", Tenant: Tenant{APIKeyID: 1, Key: "tenant"}, Status: "active", Version: 1, CreatedAt: time.Now(), Lineage: v.Lineage}
	var payload []byte
	mock.ExpectExec("INSERT INTO guard_taints").WithArgs(c.ID, c.Key, c.APIKeyID, c.AccountID, c.Status, c.Version, c.CreatedAt, c.ExpiresAt, controlPayload{&payload}).WillReturnResult(sqlmock.NewResult(1, 1))
	if err := store.PutControl(ctx, c); err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery("SELECT payload,status,version FROM guard_taints").WillReturnRows(sqlmock.NewRows([]string{"payload", "status", "version"}).AddRow(payload, "active", 1))
	got, err := store.Controls(ctx, "taint")
	if err != nil || len(got) != 1 || !TaintReplay(v, got[0].Lineage) {
		t.Fatalf("persisted taint failed to block replay: %+v %v", got, err)
	}
	public := controlJSON(got[0])
	if _, exists := public["lineage"]; exists {
		t.Fatal("private lineage exposed by admin API")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSQLControlReleaseUsesCompareAndSwapAndAtomicAudit(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	store := NewStore(db)
	ctx := context.Background()
	query := regexp.QuoteMeta("UPDATE guard_denies SET status=$1,version=version+1 WHERE id=$2 AND status='active' AND version=$3 RETURNING version")
	mock.ExpectBegin()
	mock.ExpectQuery(query).WithArgs("released", "deny-1", 1).WillReturnRows(sqlmock.NewRows([]string{"version"}).AddRow(2))
	mock.ExpectExec("INSERT INTO guard_admin_actions").WithArgs(sqlmock.AnyArg(), "admin:1", "deny_released", "deny-1", "reviewed", 1, 2).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()
	if version, err := store.Release(ctx, "deny", "deny-1", 1, "reviewed", "admin:1"); err != nil || version != 2 {
		t.Fatal(version, err)
	}
	mock.ExpectBegin()
	mock.ExpectQuery(query).WithArgs("released", "deny-1", 1).WillReturnError(sql.ErrNoRows)
	mock.ExpectRollback()
	if _, err := store.Release(ctx, "deny", "deny-1", 1, "reviewed", "admin:1"); err != ErrConflict {
		t.Fatal("stale version accepted", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
func TestSQLOnlyTriggeredEventHasEvidenceAndExpiredEvidenceIsUnavailable(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	store := NewStore(db)
	e := Event{ID: "event-1", OccurredAt: time.Now(), LogicalRequestID: "logical", Tenant: Tenant{APIKeyID: 1, Key: "tenant"}, Platform: "anthropic", Category: "cyber", Stage: "upstream", Decision: "block_request", EvidenceStatus: "available", EvidenceExpiresAt: time.Now().Add(-time.Hour)}
	b, _ := json.Marshal(e)
	mock.ExpectQuery("SELECT event,CASE WHEN evidence_expires_at>NOW()").WithArgs("event-1").WillReturnRows(sqlmock.NewRows([]string{"event", "snapshot", "expires", "threshold"}).AddRow(b, nil, e.EvidenceExpiresAt, []byte(`{}`)))
	got, err := store.Event(context.Background(), "event-1")
	if err != nil || got.Evidence != nil || got.EvidenceStatus != "expired" {
		t.Fatal(got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

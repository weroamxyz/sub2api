package roamguard

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestSQLControlReleaseUsesCompareAndSwapAndAtomicAudit(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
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
	defer db.Close()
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

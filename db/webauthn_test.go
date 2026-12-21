package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestWebAuthnCredentialsCRUDAndSignCount(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	suffix := fmt.Sprintf("test-%d", time.Now().UnixNano())
	rpID := "artex.int"
	credID := "cred-" + suffix
	rowID := "id-" + suffix
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM webauthn_credentials WHERE id=$1`, rowID) })

	created, err := d.CreateWebAuthnCredential(&WebAuthnCredential{
		ID:            rowID,
		Username:      "ARTEX",
		RPID:          rpID,
		CredentialID:  credID,
		PublicKeyCOSE: []byte{0xa1, 0x01, 0x02},
		Alg:           -7,
		SignCount:     0,
		Transports:    "internal",
		Label:         "Test MacBook",
	})
	if err != nil {
		t.Fatalf("CreateWebAuthnCredential: %v", err)
	}
	if created.ID != rowID || created.RPID != rpID || created.CreatedAt.IsZero() {
		t.Fatalf("unexpected created row: %+v", created)
	}

	// Duplicate (rp_id, credential_id) must be rejected.
	if _, err := d.CreateWebAuthnCredential(&WebAuthnCredential{
		ID:            rowID + "-dup",
		Username:      "ARTEX",
		RPID:          rpID,
		CredentialID:  credID,
		PublicKeyCOSE: []byte{0xa1, 0x01, 0x02},
		Alg:           -7,
	}); !errors.Is(err, ErrWebAuthnCredentialExists) {
		t.Fatalf("duplicate create err = %v, want ErrWebAuthnCredentialExists", err)
	}

	got, err := d.GetWebAuthnCredentialByRPAndCredID(rpID, credID)
	if err != nil || got == nil || got.ID != rowID {
		t.Fatalf("GetWebAuthnCredentialByRPAndCredID = %+v, err=%v", got, err)
	}

	// Zero -> zero sign count is valid (Apple platform authenticators).
	if err := d.UpdateWebAuthnCredentialUsage(rowID, 0); err != nil {
		t.Fatalf("update 0->0 failed: %v", err)
	}
	// Zero -> 5 is valid.
	if err := d.UpdateWebAuthnCredentialUsage(rowID, 5); err != nil {
		t.Fatalf("update 0->5 failed: %v", err)
	}
	// 5 -> 5 (equal) must fail rollback check.
	if err := d.UpdateWebAuthnCredentialUsage(rowID, 5); !errors.Is(err, ErrWebAuthnSignCountRollback) {
		t.Fatalf("update 5->5 err = %v, want ErrWebAuthnSignCountRollback", err)
	}
	// 5 -> 3 (lower) must fail rollback check.
	if err := d.UpdateWebAuthnCredentialUsage(rowID, 3); !errors.Is(err, ErrWebAuthnSignCountRollback) {
		t.Fatalf("update 5->3 err = %v, want ErrWebAuthnSignCountRollback", err)
	}
	// 5 -> 6 (strictly higher) succeeds.
	if err := d.UpdateWebAuthnCredentialUsage(rowID, 6); err != nil {
		t.Fatalf("update 5->6 failed: %v", err)
	}

	byUser, err := d.ListWebAuthnCredentialsByUser("artex")
	if err != nil || len(byUser) == 0 {
		t.Fatalf("ListWebAuthnCredentialsByUser = %+v, err=%v", byUser, err)
	}
	byRP, err := d.ListWebAuthnCredentialsByRP(rpID)
	if err != nil || len(byRP) == 0 {
		t.Fatalf("ListWebAuthnCredentialsByRP = %+v, err=%v", byRP, err)
	}

	// Wrong user cannot delete another user's credential.
	ok, err := d.DeleteWebAuthnCredential(rowID, "other-user")
	if err != nil || ok {
		t.Fatalf("delete by wrong user = (%v, %v), want (false, nil)", ok, err)
	}
	// Owner can delete.
	ok, err = d.DeleteWebAuthnCredential(rowID, "ARTEX")
	if err != nil || !ok {
		t.Fatalf("delete by owner = (%v, %v), want (true, nil)", ok, err)
	}
}

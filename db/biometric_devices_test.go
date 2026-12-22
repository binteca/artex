package db

import (
	"fmt"
	"testing"
	"time"
)

func TestBiometricDevicesCRUDAndReenroll(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	suffix := fmt.Sprintf("bio-%d", time.Now().UnixNano())
	deviceID := "dev-" + suffix
	rowID := "id-" + suffix
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM biometric_devices WHERE device_id=$1`, deviceID) })

	created, err := d.UpsertBiometricDevice(&BiometricDevice{
		ID:            rowID,
		DeviceID:      deviceID,
		Username:      "ARTEX",
		DeviceLabel:   "Charles iPhone",
		Platform:      "ios",
		PublicKeySPKI: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestkey1",
		RPID:          "artex.int",
	})
	if err != nil {
		t.Fatalf("UpsertBiometricDevice: %v", err)
	}
	if created.ID != rowID || created.DeviceID != deviceID || created.RevokedAt != nil || created.CreatedAt.IsZero() {
		t.Fatalf("unexpected created device: %+v", created)
	}

	got, err := d.GetActiveBiometricDevice(deviceID)
	if err != nil || got == nil || got.DeviceID != deviceID {
		t.Fatalf("GetActiveBiometricDevice = (%+v, %v)", got, err)
	}

	if err := d.TouchBiometricDevice(deviceID); err != nil {
		t.Fatalf("TouchBiometricDevice: %v", err)
	}

	listed, err := d.ListBiometricDevicesByUser("artex")
	if err != nil {
		t.Fatalf("ListBiometricDevicesByUser: %v", err)
	}
	found := false
	for _, item := range listed {
		if item.DeviceID == deviceID {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected %s in ListBiometricDevicesByUser, got %+v", deviceID, listed)
	}

	// Wrong user cannot revoke.
	ok, err := d.RevokeBiometricDevice(deviceID, "other-user")
	if err != nil || ok {
		t.Fatalf("revoke by wrong user = (%v, %v), want (false, nil)", ok, err)
	}
	// Owner revokes.
	ok, err = d.RevokeBiometricDevice(deviceID, "ARTEX")
	if err != nil || !ok {
		t.Fatalf("revoke by owner = (%v, %v), want (true, nil)", ok, err)
	}
	// Second revoke returns false.
	ok, err = d.RevokeBiometricDevice(deviceID, "ARTEX")
	if err != nil || ok {
		t.Fatalf("second revoke = (%v, %v), want (false, nil)", ok, err)
	}
	// Active lookup now returns nil.
	got, err = d.GetActiveBiometricDevice(deviceID)
	if err != nil || got != nil {
		t.Fatalf("GetActiveBiometricDevice after revoke = (%+v, %v), want (nil, nil)", got, err)
	}

	// Re-enroll clears revoked_at and rotates key/label.
	reenrolled, err := d.UpsertBiometricDevice(&BiometricDevice{
		ID:            rowID + "-new",
		DeviceID:      deviceID,
		Username:      "ARTEX",
		DeviceLabel:   "Charles iPhone 16",
		Platform:      "ios",
		PublicKeySPKI: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestkey2",
		RPID:          "artex.int",
	})
	if err != nil {
		t.Fatalf("re-enroll UpsertBiometricDevice: %v", err)
	}
	if reenrolled.RevokedAt != nil || reenrolled.DeviceLabel != "Charles iPhone 16" || reenrolled.PublicKeySPKI != "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestkey2" {
		t.Fatalf("unexpected re-enrolled device: %+v", reenrolled)
	}
}

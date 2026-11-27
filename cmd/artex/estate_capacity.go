package main

import (
	"errors"
	"time"
)

// A nil observation is valid for older inventories and unreachable storage.
// Pointer counts distinguish exhausted capacity from missing input fields.
type tankBackupCapacity struct {
	MeasuredAt      string
	TotalInodes     uint64
	AvailableInodes *uint64
	AvailableBytes  *uint64
}

func (c *tankBackupCapacity) inodeStatus(observed string) (string, error) {
	if c == nil {
		return "unobserved", nil
	}
	if c.TotalInodes == 0 || c.AvailableInodes == nil || *c.AvailableInodes > c.TotalInodes || c.AvailableBytes == nil {
		return "", errors.New("incomplete or inconsistent Tank capacity counts")
	}
	start, startErr := time.Parse(time.RFC3339Nano, observed)
	measured, sampleErr := time.Parse(time.RFC3339Nano, c.MeasuredAt)
	if startErr != nil || sampleErr != nil || measured.Before(start.Add(-5*time.Minute)) || measured.After(start.Add(5*time.Minute)) {
		return "", errors.New("Tank measurement must be within five minutes of the estate observation")
	}

	// ceil(total / 100) is the first integer count with at least 1% free.
	minimum := (c.TotalInodes-1)/100 + 1
	if *c.AvailableInodes < minimum {
		return "below 1% free", nil
	}
	return "at least 1% free", nil
}

type tankInodeStatuses struct {
	TankInodeStatus        string
	TankArchiveInodeStatus string
}

func classifyTankInodes(observed string, nightly, archive *tankBackupCapacity) (tankInodeStatuses, error) {
	var status tankInodeStatuses
	var err error
	status.TankInodeStatus, err = nightly.inodeStatus(observed)
	if err != nil {
		return status, err
	}
	status.TankArchiveInodeStatus, err = archive.inodeStatus(observed)
	return status, err
}

package main

// Kubernetes reports a container's initial identity separately from the pod
// security context. An omitted observation has no implied UID or count.
type containerStartupUIDs struct {
	Regular *startupUIDCounts
	Init    *startupUIDCounts
}

type startupUIDCounts struct {
	Observed *int
	Root     *int
	Unknown  *int
}

func (s *startupUIDCounts) valid() bool {
	if s == nil || s.Observed == nil || s.Root == nil || s.Unknown == nil {
		return false
	}
	return *s.Root >= 0 && *s.Unknown >= 0 && *s.Observed >= *s.Unknown &&
		*s.Root <= *s.Observed-*s.Unknown
}

func (s containerStartupUIDs) valid() bool {
	return s.Regular.valid() && s.Init.valid()
}

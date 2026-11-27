package main

// Pointers distinguish a measured zero from a missing count in an audit input.
type restoreClassCounts struct {
	Total, Deny, WarnOnly, NoVerifiedBinding *int
}

func (r *restoreClassCounts) valid() bool {
	if r == nil {
		return true
	}
	for _, n := range []*int{r.Total, r.Deny, r.WarnOnly, r.NoVerifiedBinding} {
		if n == nil || *n < 0 || *n > 1000000 {
			return false
		}
	}
	return *r.Total == *r.Deny+*r.WarnOnly+*r.NoVerifiedBinding
}

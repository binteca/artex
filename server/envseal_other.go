//go:build !linux && !darwin

package server

// reexecSealed is not available on this platform: the handoff depends on an
// in-place Unix exec that replaces the kernel environment block.
func reexecSealed(env []string, payload []byte) error {
	return errSealUnsupported
}

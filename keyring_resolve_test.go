package keyctl

import (
	"errors"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// joinSessionKeyring gives the calling thread, and only the calling thread, a
// new session keyring of its own. The package exports no wrapper for this
// command, so the test issues it directly.
func joinSessionKeyring(name string) error {
	b, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL,
		uintptr(keyctlJoinSessionKeyring), uintptr(unsafe.Pointer(b)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// TestSpecialKeyringsResolveToSerials checks that the keyrings named by the
// special ids come back identified by their serial number and not by the
// special id itself. A special id is resolved by the kernel against the
// calling thread, so a Keyring that kept one would mean a different keyring
// depending on which thread happened to use it.
func TestSpecialKeyringsResolveToSerials(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func() (Keyring, error)
	}{
		{"session", SessionKeyring},
		{"user", UserKeyring},
		{"user-session", UserSessionKeyring},
		{"thread", ThreadKeyring},
		{"process", ProcessKeyring},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, err := tc.open()
			if err != nil {
				t.Skipf("%v keyring is unavailable here: %v", tc.name, err)
			}
			if got := ring.Id(); got <= 0 {
				t.Errorf("got id %v, want a serial number: the special id was "+
					"not resolved, so this keyring means whatever keyring the "+
					"calling thread has", got)
			}
		})
	}
}

// TestSessionKeyringIsStableAcrossThreads checks the consequence of the
// above, from a thread that has joined a session keyring of its own, which is
// what a program that issues KEYCTL_JOIN_SESSION_KEYRING does to the thread it
// runs on. A Keyring taken before that join must still name the keyring it
// named when it was taken.
//
// Resolving the id does not give the other thread possession of that keyring,
// so reading through the handle can still be refused (EACCES); what it rules
// out is the far worse outcome, where the handle quietly follows the thread to
// a different, empty session keyring and a key that is present is reported as
// absent (ENOKEY), which cannot be told from an ordinary miss by the caller.
func TestSessionKeyringIsStableAcrossThreads(t *testing.T) {
	ring, err := SessionKeyring()
	if err != nil {
		t.Skipf("no session keyring here: %v", err)
	}
	id := ring.Id()

	key, err := ring.Add("resolve-test", []byte("stable"))
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	t.Cleanup(func() { _ = key.Unlink() })

	type result struct {
		id      int32
		joined  bool
		searchE error
	}
	resCh := make(chan result, 1)
	go func() {
		// Lock the OS thread and intentionally do not unlock it:
		// joinSessionKeyring mutates the thread's session keyring, so exiting
		// locked lets the Go runtime terminate the tainted OS thread instead
		// of returning it to the pool.
		runtime.LockOSThread()
		var res result
		if err := joinSessionKeyring("resolve-test-other"); err != nil {
			resCh <- res // nothing to prove if the join is not permitted
			return
		}
		res.joined = true
		res.id = ring.Id()
		_, res.searchE = ring.Search("resolve-test")
		resCh <- res
	}()

	res := <-resCh
	if !res.joined {
		t.Skip("joining a session keyring is not permitted here")
	}
	if res.id != id {
		t.Errorf("keyring id changed with the thread: got %v, want %v", res.id, id)
	}
	// ENOKEY means the handle resolved against the newly joined empty session
	// keyring (or the key went missing), rather than searching the original
	// keyring (which succeeds or returns EACCES if possession was lost).
	if errors.Is(res.searchE, unix.ENOKEY) {
		t.Errorf("searching the keyring taken before the join reported the key "+
			"as absent (%v); the handle named a different keyring than the one "+
			"the key was added to", res.searchE)
	}
}

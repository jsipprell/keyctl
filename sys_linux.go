package keyctl

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

type keyctlCommand int

type keyId int32

const (
	keySpecThreadKeyring      keyId = -1
	keySpecProcessKeyring     keyId = -2
	keySpecSessionKeyring     keyId = -3
	keySpecUserKeyring        keyId = -4
	keySpecUserSessionKeyring keyId = -5
	keySpecGroupKeyring       keyId = -6
	keySpecReqKeyAuthKey      keyId = -7
)

const (
	keyctlGetKeyringId keyctlCommand = iota
	keyctlJoinSessionKeyring
	keyctlUpdate
	keyctlRevoke
	keyctlChown
	keyctlSetPerm
	keyctlDescribe
	keyctlClear
	keyctlLink
	keyctlUnlink
	keyctlSearch
	keyctlRead
	keyctlInstantiate
	keyctlNegate
	keyctlSetReqKeyKeyring
	keyctlSetTimeout
	keyctlAssumeAuthority
)

var debugSyscalls bool

func (id keyId) Id() int32 {
	return int32(id)
}

func (cmd keyctlCommand) String() string {
	switch cmd {
	case keyctlGetKeyringId:
		return "keyctlGetKeyringId"
	case keyctlJoinSessionKeyring:
		return "keyctlJoinSessionKeyring"
	case keyctlUpdate:
		return "keyctlUpdate"
	case keyctlRevoke:
		return "keyctlRevoke"
	case keyctlChown:
		return "keyctlChown"
	case keyctlSetPerm:
		return "keyctlSetPerm"
	case keyctlDescribe:
		return "keyctlDescribe"
	case keyctlClear:
		return "keyctlClear"
	case keyctlLink:
		return "keyctlLink"
	case keyctlUnlink:
		return "keyctlUnlink"
	case keyctlSearch:
		return "keyctlSearch"
	case keyctlRead:
		return "keyctlRead"
	case keyctlInstantiate:
		return "keyctlInstantiate"
	case keyctlNegate:
		return "keyctlNegate"
	case keyctlSetReqKeyKeyring:
		return "keyctlSetReqKeyKeyring"
	case keyctlSetTimeout:
		return "keyctlSetTimeout"
	case keyctlAssumeAuthority:
		return "keyctlAssumeAuthority"
	}
	panic("bad arg")
}

func keyctl_SetTimeout(id keyId, nsecs uint) error {
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, uintptr(keyctlSetTimeout), uintptr(id), uintptr(nsecs))
	if errno != 0 {
		return errno
	}
	return nil
}

func keyctl_Read(id keyId, b *byte, size int) (int32, error) {
	v1, _, errno := unix.Syscall6(unix.SYS_KEYCTL, uintptr(keyctlRead), uintptr(id), uintptr(unsafe.Pointer(b)), uintptr(size), 0, 0)
	if errno != 0 {
		return -1, errno
	}

	return int32(v1), nil
}

func keyctl_Link(id, ring keyId) error {
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, uintptr(keyctlLink), uintptr(id), uintptr(ring))
	if errno != 0 {
		return errno
	}
	return nil
}

func keyctl_Unlink(id, ring keyId) error {
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, uintptr(keyctlUnlink), uintptr(id), uintptr(ring))
	if errno != 0 {
		return errno
	}
	return nil
}

func keyctl_Chown(id keyId, user, group int) error {
	_, _, errno := unix.Syscall6(unix.SYS_KEYCTL, uintptr(keyctlChown), uintptr(id), uintptr(user), uintptr(group), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func keyctl_SetPerm(id keyId, perm uint32) error {
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, uintptr(keyctlSetPerm), uintptr(id), uintptr(perm))
	if errno != 0 {
		return errno
	}
	return nil
}

func add_key(keyType, keyDesc string, payload []byte, id int32) (int32, error) {
	var (
		err    error
		errno  unix.Errno
		b1, b2 *byte
		r1     uintptr
		pptr   unsafe.Pointer
	)

	if b1, err = unix.BytePtrFromString(keyType); err != nil {
		return 0, err
	}

	if b2, err = unix.BytePtrFromString(keyDesc); err != nil {
		return 0, err
	}

	if len(payload) > 0 {
		pptr = unsafe.Pointer(&payload[0])
	}
	r1, _, errno = unix.Syscall6(unix.SYS_ADD_KEY,
		uintptr(unsafe.Pointer(b1)),
		uintptr(unsafe.Pointer(b2)),
		uintptr(pptr),
		uintptr(len(payload)),
		uintptr(id),
		0)

	if errno != 0 {
		err = errno
		return 0, err
	}
	return int32(r1), nil
}

func getfsgid() (int32, error) {
	var (
		a1    int32
		err   error
		errno unix.Errno
		r1    uintptr
	)

	a1 = -1
	if r1, _, errno = unix.Syscall(unix.SYS_SETFSGID, uintptr(a1), 0, 0); errno != 0 {
		err = errno
		return int32(-1), err
	}
	return int32(r1), nil
}

func newKeyring(id keyId) (*keyring, error) {
	r1, _, errno := unix.Syscall(unix.SYS_KEYCTL, uintptr(keyctlGetKeyringId), uintptr(id), uintptr(1))
	if errno != 0 {
		return nil, errno
	}

	// KEYCTL_GET_KEYRING_ID returns the keyring's serial number, which is what
	// the returned keyring must hold. The special ids (keySpecSessionKeyring
	// and friends, all negative) are not serial numbers: they name a keyring
	// relative to the caller, and the kernel resolves them against the calling
	// thread, which is cloned with its own credentials and may have joined a
	// different session keyring. Keeping a special id here would hand back a
	// keyring that means a different keyring on each thread that uses it, so a
	// key added from one goroutine need not be visible from another; worse, the
	// kernel reports a search of a keyring the caller cannot search exactly as
	// it reports a key that is not there, so the mismatch surfaces as a
	// spurious "key not found" rather than as an error.
	return &keyring{id: keyId(r1)}, nil
}

func createKeyring(parent keyId, name string) (*keyring, error) {
	id, err := add_key("keyring", name, nil, int32(parent))
	if err != nil {
		return nil, err
	}

	return &keyring{id: keyId(id)}, nil
}

func searchKeyring(id keyId, name, keyType string) (keyId, error) {
	var (
		b1, b2 *byte
		err    error
	)

	if b1, err = unix.BytePtrFromString(keyType); err != nil {
		return 0, err
	}
	if b2, err = unix.BytePtrFromString(name); err != nil {
		return 0, err
	}
	r1, _, errno := unix.Syscall6(unix.SYS_KEYCTL, uintptr(keyctlSearch), uintptr(id), uintptr(unsafe.Pointer(b1)), uintptr(unsafe.Pointer(b2)), 0, 0)
	if errno != 0 {
		err = errno
	}
	return keyId(r1), err
}

func describeKeyId(id keyId) ([]byte, error) {
	var (
		b1             []byte
		size, sizeRead int
	)

	b1 = make([]byte, 64)
	size = len(b1)
	sizeRead = size + 1
	for sizeRead > size {
		r1, _, errno := unix.Syscall6(unix.SYS_KEYCTL, uintptr(keyctlDescribe), uintptr(id), uintptr(unsafe.Pointer(&b1[0])), uintptr(size), 0, 0)
		if errno != 0 {
			return nil, errno
		}
		if sizeRead = int(r1); sizeRead > size {
			b1 = make([]byte, sizeRead)
			size = sizeRead
			sizeRead++
		} else {
			size = sizeRead
		}
	}

	return b1[:size-1], nil
}

func listKeys(id keyId) ([]keyId, error) {
	var (
		b1             []byte
		size, sizeRead int
	)

	bsz := 4
	b1 = make([]byte, 16*bsz)
	size = len(b1)
	sizeRead = size + 1
	for sizeRead > size {
		r1, _, errno := unix.Syscall6(unix.SYS_KEYCTL, uintptr(keyctlRead), uintptr(id), uintptr(unsafe.Pointer(&b1[0])), uintptr(size), 0, 0)
		if errno != 0 {
			return nil, errno
		}

		if sizeRead = int(r1); sizeRead > size {
			b1 = make([]byte, sizeRead)
			size = sizeRead
			sizeRead++
		} else {
			size = sizeRead
		}
	}
	keys := make([]keyId, size/bsz)
	for i := range keys {
		keys[i] = *((*keyId)(unsafe.Pointer(&b1[i*bsz])))
	}

	return keys, nil
}

func updateKey(id keyId, payload []byte) error {
	size := len(payload)
	if size == 0 {
		payload = make([]byte, 1)
	}
	_, _, errno := unix.Syscall6(unix.SYS_KEYCTL, uintptr(keyctlUpdate), uintptr(id), uintptr(unsafe.Pointer(&payload[0])), uintptr(size), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

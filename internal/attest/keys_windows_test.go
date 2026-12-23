//go:build windows

package attest

import (
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestWindowsKeyACL enforces #191's falsification contract:
//   - GenerateKey writes a key whose ACL passes LoadPrivateKey on Windows;
//   - granting Everyone read access causes LoadPrivateKey to refuse the key;
//   - passing the .pub file still reports errPublicKeyGiven.
func TestWindowsKeyACL(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "op")
	if _, err := GenerateKey(prefix); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	keyPath := prefix + ".key"
	if _, err := LoadPrivateKey(keyPath); err != nil {
		t.Fatalf("LoadPrivateKey on freshly generated key: %v", err)
	}

	// Passing the public key still names that mistake rather than asking to fix ACLs.
	if _, err := LoadPrivateKey(prefix + ".pub"); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Fatalf("LoadPrivateKey(.pub) = %v, want public key error", err)
	}

	// Falsification: grant Everyone read access and assert LoadPrivateKey refuses.
	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Everyone): %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(keyPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	oldDACL, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	newDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(worldSID),
		},
	}}, oldDACL)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(newDACL)))

	if err := windows.SetNamedSecurityInfo(
		keyPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, newDACL, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo: %v", err)
	}

	if _, err := LoadPrivateKey(keyPath); err == nil || !strings.Contains(err.Error(), "readable by other users") {
		t.Fatalf("LoadPrivateKey after granting Everyone read access = %v, want refusal", err)
	}
}

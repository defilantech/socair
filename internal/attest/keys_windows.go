//go:build windows

package attest

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// restrictPrivateKey replaces the file's DACL on Windows with a protected DACL
// granting access exclusively to the current user (owner), SYSTEM, and
// Administrators, disabling inherited ACEs from parent directories.
func restrictPrivateKey(path string) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current Windows user SID: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("create SYSTEM SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("create Administrators SID: %w", err)
	}

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_ALIAS,
				TrusteeValue: windows.TrusteeValueFromSID(adminsSID),
			},
		},
	}

	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build private key ACL for %s: %w", path, err)
	}

	const flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("set private key ACL on %s: %w", path, err)
	}
	return nil
}

// checkPrivateKeyPermissions verifies that path's Windows DACL grants access
// only to the file's owner, SYSTEM, and Administrators. Any ACCESS_ALLOWED ACE
// for another SID (such as Everyone, Users, or Authenticated Users), or a null
// DACL, refuses the key.
func checkPrivateKeyPermissions(path string, _ os.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect ACL on private key %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner SID on private key %s: %w", path, err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL on private key %s: %w", path, err)
	}
	if dacl == nil || defaulted {
		if isPublicKeyFile(path) {
			return errPublicKeyGiven(path)
		}
		return fmt.Errorf("private key %s has no explicit DACL (accessible to other users); restrict its ACL to owner, SYSTEM, and Administrators only", path)
	}

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("create SYSTEM SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("create Administrators SID: %w", err)
	}
	// On Windows, an elevated member of Administrators creates files owned by
	// BUILTIN\Administrators rather than the user's own SID, so allow the
	// current process user alongside the file's owner, SYSTEM, and Administrators.
	var currentUserSID *windows.SID
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && u != nil {
		currentUserSID = u.User.Sid
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d on private key %s: %w", i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if (owner != nil && sid.Equals(owner)) ||
			(currentUserSID != nil && sid.Equals(currentUserSID)) ||
			sid.Equals(systemSID) ||
			sid.Equals(adminsSID) {
			continue
		}
		if isPublicKeyFile(path) {
			return errPublicKeyGiven(path)
		}
		who := sid.String()
		if acct, dom, _, err := sid.LookupAccount(""); err == nil && acct != "" {
			if dom != "" {
				who = dom + `\` + acct
			} else {
				who = acct
			}
		}
		return fmt.Errorf("private key %s is readable by other users (%s); restrict its ACL to owner, SYSTEM, and Administrators only", path, who)
	}
	return nil
}

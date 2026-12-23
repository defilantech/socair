//go:build !windows

package attest

import (
	"fmt"
	"os"
)

func restrictPrivateKey(string) error { return nil }

func checkPrivateKeyPermissions(path string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		// A public key handed over by mistake is readable by design: name
		// the mistake, rather than ask for a chmod that cannot help.
		if isPublicKeyFile(path) {
			return errPublicKeyGiven(path)
		}
		return fmt.Errorf("private key %s is readable by other users (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	return nil
}

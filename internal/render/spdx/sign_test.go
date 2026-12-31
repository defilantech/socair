package spdx

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/attest"
)

func testKey(t *testing.T, name string) *attest.PrivateKey {
	t.Helper()
	prefix := filepath.Join(t.TempDir(), name)
	if _, err := attest.GenerateNamedKey(prefix, name); err != nil {
		t.Fatal(err)
	}
	k, err := attest.LoadPrivateKey(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignVerifyRoundTripAndTamperRefusal(t *testing.T) {
	d := loadGolden(t, "report.json")
	k := testKey(t, "operator")
	attEnv, err := attest.Sign(*d, k)
	if err != nil {
		t.Fatal(err)
	}

	bom, env, err := Sign(attEnv, k)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !IsSignedBOM(env) {
		t.Fatalf("IsSignedBOM = false, want true")
	}
	// A signed SPDX BOM must never pass attest.Verify (it is an inventory, not a promotion ticket).
	if _, err := attest.Verify(env, attest.Keyring{k.ID: k.Public()}); err == nil {
		t.Fatalf("attest.Verify accepted a signed SPDX BOM; must refuse")
	}

	v, err := Verify(env, attest.Keyring{k.ID: k.Public()})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if v.SHA256 != strings.ToLower(d.Artifact.SHA256) {
		t.Fatalf("verified SHA256 = %s, want %s", v.SHA256, d.Artifact.SHA256)
	}
	if !bytes.Equal(bytes.TrimSpace(v.BOM), bytes.TrimSpace(bom)) {
		t.Fatalf("verified BOM differs from signed BOM")
	}

	// Wrong signing key must fail Sign (BOM signer must match attestation signer).
	other := testKey(t, "other")
	if _, _, err := Sign(attEnv, other); err == nil {
		t.Fatalf("Sign accepted a key that did not sign the attestation")
	}
	// Wrong trust key must fail Verify with ErrVerify.
	if _, err := Verify(env, attest.Keyring{other.ID: other.Public()}); !errors.Is(err, ErrVerify) {
		t.Fatalf("Verify with wrong key = %v, want ErrVerify", err)
	}

	// Tampered envelope must fail Verify.
	var raw map[string]any
	if err := json.Unmarshal(env, &raw); err != nil {
		t.Fatal(err)
	}
	p, _ := raw["payload"].(string)
	raw["payload"] = "AA" + p[2:]
	tampered, _ := json.Marshal(raw)
	if _, err := Verify(tampered, attest.Keyring{k.ID: k.Public()}); !errors.Is(err, ErrVerify) {
		t.Fatalf("Verify on tampered envelope = %v, want ErrVerify", err)
	}
}

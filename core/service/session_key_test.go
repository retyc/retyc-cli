package service

import (
	"errors"
	"testing"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/crypto"
)

// sessionFixture is a dataroom as the API returns it, opened by user: its
// session key and, unless salt is empty, its name salt.
func sessionFixture(t *testing.T, salt string) (dr *api.Dataroom, user, session string) {
	t.Helper()
	userKey, _ := crypto.GenerateKeyPair()
	sessionKey, _ := crypto.GenerateKeyPair()
	sessionPub := sessionKey.Recipient().String()

	enc, err := crypto.EncryptStringForKeys(sessionKey.String(), []string{userKey.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	dr = &api.Dataroom{SessionPrivateKeyEnc: enc, SessionPublicKey: sessionPub}
	if salt != "" {
		saltEnc, err := crypto.EncryptStringForKeys(salt, []string{sessionPub})
		if err != nil {
			t.Fatal(err)
		}
		dr.NodeNameSaltEnc = &saltEnc
	}

	return dr, userKey.String(), sessionPub
}

// A dataroom whose announced session public key is not the one of its session
// private key is refused: uploads would be encrypted for the announced key.
func TestBuildDataroomSession_RefusesForeignSessionPublicKey(t *testing.T) {
	dr, user, _ := sessionFixture(t, "salt")
	foreign, _ := crypto.GenerateKeyPair()
	dr.SessionPublicKey = foreign.Recipient().String()

	userIdentity, _ := crypto.ParseIdentity(user)
	if _, err := buildDataroomSession(dr, userIdentity); !errors.Is(err, ErrSessionKeyMismatch) {
		t.Fatalf("error = %v, want ErrSessionKeyMismatch", err)
	}
}

// The session encrypts for the key derived from its identity, whatever the
// API announces (here: nothing).
func TestBuildDataroomSession_DerivesSessionPublicKey(t *testing.T) {
	dr, user, sessionPub := sessionFixture(t, "salt")
	dr.SessionPublicKey = ""

	userIdentity, _ := crypto.ParseIdentity(user)
	sess, err := buildDataroomSession(dr, userIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if sess.PublicKey != sessionPub {
		t.Errorf("PublicKey = %q, want the derived key %q", sess.PublicKey, sessionPub)
	}
	if sess.NameSalt != "salt" {
		t.Errorf("NameSalt = %q, want salt", sess.NameSalt)
	}
}

// A dataroom without name salt is refused: its name hashes would be unsalted.
func TestBuildDataroomSession_RefusesMissingNameSalt(t *testing.T) {
	dr, user, sessionPub := sessionFixture(t, "")
	userIdentity, _ := crypto.ParseIdentity(user)

	if _, err := buildDataroomSession(dr, userIdentity); !errors.Is(err, ErrNoNameSalt) {
		t.Fatalf("no salt: error = %v, want ErrNoNameSalt", err)
	}

	// A salt that decrypts to nothing is no salt either.
	emptyEnc, err := crypto.EncryptStringForKeys("", []string{sessionPub})
	if err != nil {
		t.Fatal(err)
	}
	dr.NodeNameSaltEnc = &emptyEnc
	if _, err := buildDataroomSession(dr, userIdentity); !errors.Is(err, ErrNoNameSalt) {
		t.Fatalf("empty salt: error = %v, want ErrNoNameSalt", err)
	}
}

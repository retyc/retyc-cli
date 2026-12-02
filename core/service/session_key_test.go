package service

import (
	"errors"
	"testing"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/crypto"
)

// A dataroom whose announced session public key is not the one of its session
// private key is refused: uploads would be encrypted for the announced key.
func TestBuildDataroomSession_RefusesForeignSessionPublicKey(t *testing.T) {
	user, _ := crypto.GenerateKeyPair()
	session, _ := crypto.GenerateKeyPair()
	foreign, _ := crypto.GenerateKeyPair()

	enc, err := crypto.EncryptStringForKeys(session.String(), []string{user.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}

	_, err = buildDataroomSession(&api.Dataroom{
		SessionPrivateKeyEnc: enc,
		SessionPublicKey:     foreign.Recipient().String(),
	}, user)
	if !errors.Is(err, ErrSessionKeyMismatch) {
		t.Fatalf("error = %v, want ErrSessionKeyMismatch", err)
	}
}

// The session encrypts for the key derived from its identity, whatever the
// API announces (here: nothing).
func TestBuildDataroomSession_DerivesSessionPublicKey(t *testing.T) {
	user, _ := crypto.GenerateKeyPair()
	session, _ := crypto.GenerateKeyPair()

	enc, err := crypto.EncryptStringForKeys(session.String(), []string{user.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}

	sess, err := buildDataroomSession(&api.Dataroom{SessionPrivateKeyEnc: enc}, user)
	if err != nil {
		t.Fatal(err)
	}
	if want := session.Recipient().String(); sess.PublicKey != want {
		t.Errorf("PublicKey = %q, want the derived key %q", sess.PublicKey, want)
	}
}

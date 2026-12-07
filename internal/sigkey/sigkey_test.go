package sigkey

import (
	"encoding/hex"
	"strings"
	"testing"
)

const testKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func TestDecryptRoundTrip(t *testing.T) {
	enc, err := Encrypt("pw", testKey, "v10", 1003)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt("pw", enc, "v10", 1003)
	if err != nil || got != testKey {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDecryptWrongPassword(t *testing.T) {
	enc, err := Encrypt("pw", testKey, "v10", 1003)
	if err != nil {
		t.Fatal(err)
	}
	// A wrong password must always give an error, never a garbage key.
	for i := range 200 {
		pw := "wrong" + strings.Repeat("x", i)
		if k, err := Decrypt(pw, enc, "v10", 1003); err == nil {
			t.Fatalf("password %q: got key %q, want error", pw, k)
		}
	}
}

func TestDecryptMalformed(t *testing.T) {
	for _, in := range []string{"", "7631", "zz", hex.EncodeToString([]byte("v10")), hex.EncodeToString([]byte("v10abc"))} {
		if _, err := Decrypt("pw", in, "v10", 1); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

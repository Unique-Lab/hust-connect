// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

func TestEncryptPKCS1v15Chunks(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(strings.Repeat("long-password-", 20))

	ciphertext, err := encryptPKCS1v15Chunks(&privateKey.PublicKey, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	blockSize := privateKey.PublicKey.Size()
	if len(ciphertext)%blockSize != 0 || len(ciphertext) <= blockSize {
		t.Fatalf("expected multiple complete RSA blocks, got %d bytes", len(ciphertext))
	}

	decrypted := make([]byte, 0, len(plaintext))
	for offset := 0; offset < len(ciphertext); offset += blockSize {
		chunk, err := rsa.DecryptPKCS1v15(rand.Reader, privateKey, ciphertext[offset:offset+blockSize])
		if err != nil {
			t.Fatal(err)
		}
		decrypted = append(decrypted, chunk...)
	}
	if string(decrypted) != string(plaintext) {
		t.Fatal("decrypted chunks do not match the original plaintext")
	}
}

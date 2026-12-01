// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
)

func encryptPKCS1v15Chunks(pub *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	maxChunkSize := pub.Size() - 11
	if maxChunkSize <= 0 {
		return nil, fmt.Errorf("RSA public key is too small")
	}

	ciphertext := make([]byte, 0, ((len(plaintext)+maxChunkSize-1)/maxChunkSize)*pub.Size())
	for len(plaintext) > 0 {
		chunkSize := min(len(plaintext), maxChunkSize)
		chunk, err := rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext[:chunkSize])
		if err != nil {
			return nil, err
		}
		ciphertext = append(ciphertext, chunk...)
		plaintext = plaintext[chunkSize:]
	}
	return ciphertext, nil
}

// encryptChallengeResponse encrypts a code as "<code>_<antiReplayRand>" via PKCS#1 v1.5.
func (s *Session) encryptChallengeResponse(code string) (string, error) {
	N, ok := new(big.Int).SetString(s.pubKey, 16)
	if !ok {
		return "", fmt.Errorf("invalid RSA public key modulus")
	}
	E, err := strconv.Atoi(s.pubKeyExp)
	if err != nil || E <= 0 {
		return "", fmt.Errorf("invalid RSA public key exponent %q", s.pubKeyExp)
	}
	pub := &rsa.PublicKey{N: N, E: E}
	cipherBytes, err := encryptPKCS1v15Chunks(pub, []byte(code+"_"+s.antiReplayRand))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(cipherBytes), nil
}

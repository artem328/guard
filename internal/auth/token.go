package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

var enc = base64.RawStdEncoding

type (
	TokenID  [16]byte
	RawToken [64]byte
)

type Token struct {
	ID         TokenID
	SecretHash [32]byte
}

func createToken() (t Token, raw string, err error) {
	var token RawToken

	if _, err = rand.Read(t.ID[:]); err != nil {
		return Token{}, "", fmt.Errorf("createToken: generate session id: %w", err)
	}
	if _, err = rand.Read(token[:]); err != nil {
		return Token{}, "", fmt.Errorf("createToken: generate session token: %w", err)
	}

	t.SecretHash = sha256.Sum256(token[:])

	raw = enc.EncodeToString(t.ID[:]) + "." + enc.EncodeToString(token[:])

	return
}

func ParseToken(raw string) (id TokenID, r RawToken, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		err = fmt.Errorf("ParseToken: invalid token format")

		return
	}

	idBuf := make([]byte, enc.DecodedLen(len(parts[0])))
	n, err := enc.Decode(idBuf, []byte(parts[0]))
	if err != nil {
		err = fmt.Errorf("ParseToken: decode id: %w", err)
		return
	}
	if n != len(id) {
		err = fmt.Errorf("PraseToken: invalid format: %w", err)
		return
	}
	copy(id[:], idBuf[:n])

	rBuf := make([]byte, enc.DecodedLen(len(parts[1])))
	n, err = enc.Decode(rBuf, []byte(parts[1]))
	if err != nil {
		err = fmt.Errorf("ParseToken: decode token: %w", err)
		return
	}
	if n != len(r) {
		err = fmt.Errorf("ParseToken: invalid format: %w", err)
		return
	}
	copy(r[:], rBuf[:n])

	return
}

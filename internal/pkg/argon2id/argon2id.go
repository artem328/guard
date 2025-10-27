package argon2id

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	DefaultMemory     uint32 = 19 * 1024
	DefaultTime       uint32 = 2
	DefaultThreads    uint8  = 1
	DefaultKeyLength  uint32 = 32
	DefaultSaltLength uint32 = 16
)

var defaultRand = rand.Reader

var ErrInvalidFormat = errors.New("invalid argon2id hash format")

type Argon2id struct {
	Memory     uint32
	Time       uint32 // Number of iterations
	Threads    uint8  // Parallelism
	KeyLength  uint32 // Length of the derived key
	SaltLength uint32 // Salt length in bytes
	Rand       io.Reader
}

func (h Argon2id) Hash(secret []byte) (string, error) {
	salt, err := h.salt()
	if err != nil {
		return "", err
	}

	hash, mem, time, threads := h.hash(secret, salt)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", mem, time, threads, b64Salt, b64Hash), nil
}

func (h Argon2id) Equal(raw, hashed []byte) (bool, error) {
	// Parse the encoded hash
	parts := strings.Split(string(hashed), "$")
	if len(parts) != 6 {
		return false, ErrInvalidFormat
	}

	if parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, ErrInvalidFormat
	}

	var (
		mem, time uint32
		threads   uint8
	)

	_, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &time, &threads)
	if err != nil {
		return false, ErrInvalidFormat
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidFormat
	}

	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, ErrInvalidFormat
	}

	//nolint:gosec // uint32 will be enough
	computedHash := argon2.IDKey(raw, salt, time, mem, threads, uint32(len(hash)))

	return subtle.ConstantTimeCompare(hash, computedHash) == 1, nil
}

func (h Argon2id) salt() ([]byte, error) {
	var (
		r = h.Rand
		l = h.SaltLength
	)

	if r == nil {
		r = defaultRand
	}

	if l < 1 {
		l = DefaultSaltLength
	}

	salt := make([]byte, l)
	if _, err := r.Read(salt); err != nil {
		return nil, err
	}

	return salt, nil
}

func (h Argon2id) hash(password, salt []byte) (hash []byte, mem uint32, time uint32, threads uint8) {
	mem = h.Memory
	time = h.Time
	threads = h.Threads

	var l = h.KeyLength

	if time < 1 {
		time = DefaultTime
	}

	if mem < 1 {
		mem = DefaultMemory
	}

	if threads < 1 {
		threads = DefaultThreads
	}

	if l < 1 {
		l = DefaultKeyLength
	}

	hash = argon2.IDKey(password, salt, time, mem, threads, l)

	return
}

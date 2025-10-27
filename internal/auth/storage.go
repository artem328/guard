package auth

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

var _ Storage = (*FileCachedStorage)(nil)

type FileCachedStorage struct {
	file           string
	userByUsername map[string]User

	mu                sync.RWMutex
	sessionsByTokenID map[TokenID]Session
}

func NewFileCachedStorage(file string, users []User) (*FileCachedStorage, error) {
	s := &FileCachedStorage{
		file:              file,
		userByUsername:    make(map[string]User, len(users)),
		sessionsByTokenID: make(map[TokenID]Session),
	}
	for _, u := range users {
		s.userByUsername[u.Username] = u
	}

	if err := s.loadFile(); err != nil {
		return nil, err
	}

	return s, nil
}

func (s *FileCachedStorage) Authenticate(username, password string, hc hashComparer) bool {
	u, ok := s.userByUsername[username]
	if !ok {
		return false
	}

	ok, err := hc.Equal([]byte(password), []byte(u.Password))

	return err == nil && ok
}

func (s *FileCachedStorage) CreateSession(username string) (sess Session, raw string, err error) {
	u, ok := s.userByUsername[username]
	if !ok {
		return Session{}, "", fmt.Errorf("user %s not exists", username)
	}

	if sess.Token, raw, err = createToken(); err != nil {
		return Session{}, "", err
	}

	sess.Username = username
	sess.TTL = u.TTL
	sess.ExpiresAt = time.Now().Add(sess.TTL)

	s.mu.Lock()
	s.sessionsByTokenID[sess.Token.ID] = sess
	s.mu.Unlock()

	return sess, raw, nil
}

func (s *FileCachedStorage) FindSession(id TokenID) (sess Session, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, ok = s.sessionsByTokenID[id]
	if ok && !time.Now().Before(sess.ExpiresAt) {
		return Session{}, false
	}

	return
}

func (s *FileCachedStorage) DeleteSession(id TokenID) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.sessionsByTokenID, id)
}

func (s *FileCachedStorage) ExtendSession(id TokenID) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessionsByTokenID[id]
	if !ok {
		return time.Time{}, false
	}

	sess.ExpiresAt = time.Now().Add(sess.TTL)

	s.sessionsByTokenID[id] = sess

	return sess.ExpiresAt, true
}

func (s *FileCachedStorage) Persist() error {
	s.deleteExpiredSessions()

	if s.file == "" {
		return nil
	}

	buf := bytes.NewBuffer(make([]byte, 0, 512))

	s.mu.RLock()
	err := gob.NewEncoder(buf).Encode(s.sessionsByTokenID)
	s.mu.RUnlock()

	if err != nil {
		return fmt.Errorf("persist sessions: %w", err)
	}

	f, err := os.OpenFile(s.file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("persist sessions: %w", err)
	}

	defer f.Close()

	if _, err := io.Copy(f, buf); err != nil {
		return fmt.Errorf("persist sessions: %w", err)
	}

	return nil
}

func (s *FileCachedStorage) loadFile() error {
	if s.file == "" {
		return nil
	}

	data, err := os.ReadFile(s.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}

		return fmt.Errorf("load sessions: %w", err)
	}

	s.mu.Lock()
	err = gob.NewDecoder(bytes.NewReader(data)).Decode(&s.sessionsByTokenID)
	s.mu.Unlock()

	if err != nil {
		return fmt.Errorf("load sessions: %w", err)
	}

	return nil
}

func (s *FileCachedStorage) deleteExpiredSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for token, sess := range s.sessionsByTokenID {
		if now.Before(sess.ExpiresAt) {
			continue
		}

		delete(s.sessionsByTokenID, token)
	}
}

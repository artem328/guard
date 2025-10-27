package auth

import "time"

type Session struct {
	Username  string
	Token     Token
	TTL       time.Duration
	ExpiresAt time.Time
}

type hashComparer interface {
	Equal(raw, hashed []byte) (bool, error)
}

type Storage interface {
	Authenticate(username, password string, hc hashComparer) bool
	CreateSession(username string) (_ Session, raw string, _ error)
	FindSession(TokenID) (Session, bool)
	DeleteSession(TokenID)
	ExtendSession(id TokenID) (time.Time, bool)
	Persist() error
}

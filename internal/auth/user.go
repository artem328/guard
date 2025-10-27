package auth

import (
	"fmt"
	"strings"
	"time"
)

type User struct {
	Username string
	Password string
	TTL      time.Duration
}

func ParseUsers(users string, defaultTTL time.Duration) ([]User, error) {
	uu := strings.Split(users, ";")
	u := make([]User, 0, len(uu))

	for i := 0; i < len(uu); i++ {
		conf := strings.Split(uu[i], ":")
		if len(conf) < 2 || len(conf) > 3 {
			return nil, fmt.Errorf("ParseUsers: invalid format")
		}

		usr := strings.TrimSpace(conf[0])
		pswd := strings.TrimSpace(conf[1])
		ttl := defaultTTL
		if len(conf) == 3 {
			var err error
			ttl, err = time.ParseDuration(conf[2])
			if err != nil {
				return nil, fmt.Errorf("ParseUsers: invalid ttl for user %s: %w", usr, err)
			}
		}

		u = append(u, User{
			Username: usr,
			Password: pswd,
			TTL:      ttl,
		})
	}

	return u, nil
}

package server

import (
	_ "embed"
	"errors"
	"guard/internal/auth"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

func handler(conf Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			handleGet(w, r, conf)
		case http.MethodPost:
			handlePost(w, r, conf)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func handleGet(w http.ResponseWriter, r *http.Request, conf Config) {
	c, err := r.Cookie(conf.CookieName)
	if err != nil && !errors.Is(err, http.ErrNoCookie) {
		slog.Error("Failed to retrieve cookie", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	noContent := r.Header.Get("X-Guard-No-Content") == "true"

	var (
		sess auth.Session
		ok   bool
	)

	if err == nil {
		if id, _, err := auth.ParseToken(c.Value); err == nil {
			sess, ok = conf.Store.FindSession(id)
		}
	}

	if !ok && noContent {
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	if !ok {
		writeHTML(w, http.StatusUnauthorized, func() ([]byte, error) {
			return authPage(resolveRedirectURL(r, conf), conf.Path)
		})

		return
	}

	expiresAt := sess.ExpiresAt

	if newExpires, isExtended := conf.Store.ExtendSession(sess.Token.ID); isExtended {
		setCookie(w, conf.CookieName, c.Value, newExpires)
		expiresAt = newExpires
	}

	if noContent {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	writeHTML(w, http.StatusOK, func() ([]byte, error) {
		return sessionPage(sess.Username, expiresAt, conf.Path)
	})
}

func handlePost(w http.ResponseWriter, r *http.Request, conf Config) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	if r.PostFormValue("logout") == "1" {
		handleLogout(w, r, conf)
		return
	}

	handleLogin(w, r, conf)
}

func handleLogin(w http.ResponseWriter, r *http.Request, conf Config) {
	username := r.PostFormValue("username")
	password := r.PostFormValue("password")
	redirectURL := r.PostFormValue("redirect")
	if redirectURL == "" {
		redirectURL = conf.Path
	}

	if !conf.Store.Authenticate(username, password, conf.HashComparer) {
		slog.Warn("Failed attempt to login", "username", username)
		u := *r.URL
		u.Host = ""
		u.Scheme = ""
		u.User = nil
		query := make(url.Values, len(u.Query())+1)
		for k, v := range u.Query() {
			query[k] = v
		}
		query.Set("redirect", redirectURL)
		u.RawQuery = query.Encode()

		redirect(w, u.String())
		return
	}

	sess, token, err := conf.Store.CreateSession(username)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	setCookie(w, conf.CookieName, token, sess.ExpiresAt)

	slog.Info("User logged in", "username", username, "expires_at", sess.ExpiresAt)
	redirect(w, redirectURL)
}

func handleLogout(w http.ResponseWriter, r *http.Request, conf Config) {
	c, err := r.Cookie(conf.CookieName)
	if err != nil && !errors.Is(err, http.ErrNoCookie) {
		log.Printf("Failed to retrieve cookie: %s", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	if err == nil {
		if id, _, err := auth.ParseToken(c.Value); err == nil {
			conf.Store.DeleteSession(id)
			unsetCookie(w, conf.CookieName)
		}
	}

	redirect(w, "/")
}

func writeHTML(w http.ResponseWriter, status int, page func() ([]byte, error)) {
	data, err := page()
	if err != nil {
		slog.Error("Failed to generate page", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func resolveRedirectURL(r *http.Request, conf Config) string {
	if red := r.URL.Query().Get("redirect"); red != "" {
		return red
	}

	if method := r.Header.Get("X-Forwarded-Method"); method != http.MethodGet {
		return conf.Path
	}

	if red := r.Header.Get("X-Forwarded-Uri"); red != "" {
		return red
	}

	return conf.Path
}

func setCookie(w http.ResponseWriter, cookieName, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func unsetCookie(w http.ResponseWriter, cookieName string) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
	})
}

func redirect(w http.ResponseWriter, url string) {
	w.Header().Set("Location", url)
	w.WriteHeader(http.StatusFound)
}

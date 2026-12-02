package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

// Session is what we remember about a logged-in user (kept on the server).
type Session struct {
	UserID   int
	Username string
	Role     string
	CSRF string
	Expires time.Time // Idle timeout
}

var sessionTTL = 30 * time.Minute // limiting session time

func (s Session) IsAdmin() bool { return s.Role == "admin" }

const cookieName = "session_id"

var (
	sessions   = map[string]Session{} // token -> session data
	sessionsMu sync.RWMutex           // maps are not safe for concurrent use
)

func newToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// startSession creates a brand-new token on every login. Never reusing a
// token the browser already had prevents "session fixation" attacks.
func startSession(w http.ResponseWriter, s Session) Session {
	token := newToken()
	s.CSRF = newToken()
	s.Expires = time.Now().Add(sessionTTL)
	sessionsMu.Lock()
	sessions[token] = s
	sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,                 // JavaScript cannot read this cookie
		SameSite: http.SameSiteLaxMode, // basic protection against CSRF
	})
	return s
}
func currentSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return Session{}, false
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	s, ok := sessions[c.Value]
	if !ok {
		return Session{}, false
	}
	if time.Now().After(s.Expires){
		delete(sessions, c.Value)
		return Session{}, false
	}

	s.Expires = time.Now()
	sessions[c.Value] = s
	return s, ok
}

func cleanupSessions() {
	for range time.Tick(time.Minute){
		now := time.Now()
		sessionsMu.Lock()
		for token, s := range sessions {
			if now.After(s.Expires){
				delete(sessions, token)
			}
		}
		sessionsMu.Unlock()
	}
}
func endSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		sessionsMu.Lock()
		delete(sessions, c.Value)
		sessionsMu.Unlock()
	}
	// Ask the browser to delete the cookie as well.
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
}

// ---------- Middleware (the "auth guard") ----------
// A protected handler receives the session as a third argument.
type protectedHandler func(w http.ResponseWriter, r *http.Request, s Session)

func csrfOK(r *http.Request, s Session) bool {
	switch r.Method{
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == ""{
		token = r.PostFormValue("csrf")
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

// requireLogin: not logged in -> redirect to /login.
func requireLogin(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := currentSession(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !csrfOK(r, s){
			http.Error(w, "403 - Invalid or missing CSRF token.", http.StatusForbidden)
			return
		}
		next(w, r, s)
	}
}

func requireAdmin(next protectedHandler) http.HandlerFunc{
	return requireLogin(func(w http.ResponseWriter, r *http.Request, s Session){
		if !s.IsAdmin(){
			http.Error(w, "403 - Access denied. This page is for admins only.", http.StatusForbidden)
			return
		}
		next(w, r, s)
	})
}

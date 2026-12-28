// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sudosrv/internal/sessions"
	"testing"
)

// secretMarkers are values that only an authenticated caller may ever see.
var secretMarkers = []string{sampleID("sess-SECRET"), "logid-sess-SECRET", "secretuser", "/usr/bin/secretcmd", "secretarg"}

const regressionToken = "s3cret-token-0123456789-0123456789"

func serverWithSecretSession(t *testing.T) (*Server, *sessions.Registry) {
	t.Helper()
	srv, reg := newTestServer(t, regressionToken)
	registerSample(reg, "sess-SECRET", "local", map[string]any{
		"submituser": "secretuser",
		"command":    "/usr/bin/secretcmd",
		"runargv":    []string{"secretcmd", "secretarg"},
	}, sessions.LiveStats{})
	return srv, reg
}

// serve runs one request through the handler Serve would use. An empty auth
// sends no Authorization header at all.
func serve(t *testing.T, srv *Server, method, path, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	srv.httpSrv.Handler.ServeHTTP(rec, req)
	return rec
}

func assertNoSessionData(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	response := rec.Body.String() + rec.Header().Get("Location")
	for _, m := range secretMarkers {
		if strings.Contains(response, m) {
			t.Errorf("response leaks session data %q: %s", m, response)
		}
	}
}

// sessionRoutes are the list and the sample session asked for by its
// session_id, its UUID and its log_id. Only the first two are answered.
func sessionRoutes(t *testing.T, reg *sessions.Registry) []string {
	t.Helper()
	return []string{
		"/api/v1/sessions",
		"/api/v1/sessions/" + apiID(t, reg, "sess-SECRET"),
		"/api/v1/sessions/" + sampleID("sess-SECRET"),
		"/api/v1/sessions/logid-sess-SECRET",
	}
}

// Pins bearer auth on every route, both lookup forms included. Without it
// anyone who can reach the port reads who is running what as whom.
func TestAuth_EveryRouteRejectsBadCredentials(t *testing.T) {
	srv, reg := serverWithSecretSession(t)
	credentials := []struct{ name, header string }{
		{"Missing", ""},
		{"SchemeOnly", "Bearer "},
		{"Wrong", "Bearer wrong"},
		{"SameLength", "Bearer " + regressionToken[:len(regressionToken)-1] + "X"},
		{"Prefix", "Bearer " + regressionToken[:len(regressionToken)-1]},
		{"Extension", "Bearer " + regressionToken + "X"},
		{"NoScheme", regressionToken},
		{"BasicScheme", "Basic " + regressionToken},
		{"TokenScheme", "Token " + regressionToken},
		{"SevenByteScheme", "Digest " + regressionToken},
		{"DoubleSpace", "Bearer  " + regressionToken},
	}
	// An unknown ID must answer 401 too, or 404 versus 401 tells an anonymous
	// caller which sessions exist.
	routes := append([]string{"/api/v1/sessions/no-such-session"}, sessionRoutes(t, reg)...)

	for _, c := range credentials {
		t.Run(c.name, func(t *testing.T) {
			for _, route := range routes {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					rec := serve(t, srv, method, route, c.header)
					if rec.Code != http.StatusUnauthorized {
						t.Errorf("%s %s: status = %d, want 401", method, route, rec.Code)
					}
					assertNoSessionData(t, rec)
				}
			}
		})
	}

	// The control: the markers really are served to the right token, so their
	// absence above means something.
	t.Run("CorrectTokenSeesData", func(t *testing.T) {
		for _, route := range sessionRoutes(t, reg)[:2] {
			rec := serve(t, srv, http.MethodGet, route, "Bearer "+regressionToken)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "secretuser") {
				t.Errorf("GET %s: status = %d body = %s", route, rec.Code, rec.Body)
			}
		}
	})
}

// Pins that no other method reaches the session data, with or without a token.
// A route registered without its method would serve them.
func TestAuth_OtherMethodsReturnNoData(t *testing.T) {
	srv, reg := serverWithSecretSession(t)
	methods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, "PROPFIND"}
	for _, method := range methods {
		for _, route := range sessionRoutes(t, reg) {
			for _, auth := range []string{"", "Bearer " + regressionToken} {
				rec := serve(t, srv, method, route, auth)
				if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusUnauthorized {
					t.Errorf("%s %s (auth %t): status = %d, want 405 or 401", method, route, auth != "", rec.Code)
				}
				assertNoSessionData(t, rec)
			}
		}
	}
}

// Pins that nothing outside the two routes answers with data, so no catch-all
// or alias can slip in around the auth wrapper.
func TestUnknownPathsReturnNoData(t *testing.T) {
	srv, reg := serverWithSecretSession(t)
	paths := []string{
		"/", "/api", "/api/v1", "/api/v1/", "/api/v2/sessions", "/api/v1/session",
		"/api/v1/sessions/", "/api/v1/sessions/" + apiID(t, reg, "sess-SECRET") + "/extra", "//api/v1/sessions",
		"/api/v1/../v1/sessions", "/API/V1/SESSIONS", "/debug/pprof/", "/metrics",
	}
	for _, path := range paths {
		for _, auth := range []string{"", "Bearer " + regressionToken} {
			rec := serve(t, srv, http.MethodGet, path, auth)
			if rec.Code >= 200 && rec.Code < 300 {
				t.Errorf("GET %s (auth %t): status = %d, want a non-success", path, auth != "", rec.Code)
			}
			assertNoSessionData(t, rec)
		}
	}
}

// Pins Cache-Control: no-store on every response the handlers write. Without it
// a shared cache can replay an authenticated listing to someone else.
func TestResponsesAreNotCacheable(t *testing.T) {
	srv, reg := serverWithSecretSession(t)
	good := "Bearer " + regressionToken
	tests := []struct {
		name, path, auth string
		status           int
	}{
		{"List", "/api/v1/sessions", good, http.StatusOK},
		{"Detail", "/api/v1/sessions/" + apiID(t, reg, "sess-SECRET"), good, http.StatusOK},
		{"NotFound", "/api/v1/sessions/no-such-session", good, http.StatusNotFound},
		{"Unauthorized", "/api/v1/sessions", "", http.StatusUnauthorized},
		{"BadToken", "/api/v1/sessions/" + apiID(t, reg, "sess-SECRET"), "Bearer nope", http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(t, srv, http.MethodGet, tt.path, tt.auth)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}

// Pins the handler's defensive copy of Info: the registry hands out its own
// map, so writing to a response value would rewrite the live session record.
func TestDetailCopiesInfoMap(t *testing.T) {
	_, reg := serverWithSecretSession(t)
	info, ok := reg.ByAPIID(apiID(t, reg, "sess-SECRET"))
	if !ok {
		t.Fatal("sample session missing")
	}

	out := detail(info, false)
	out.Info["submituser"] = "rewritten"
	delete(out.Info, "command")

	after, _ := reg.ByAPIID(info.APIID)
	if after.Info["submituser"] != "secretuser" || after.Info["command"] != "/usr/bin/secretcmd" {
		t.Errorf("registry record changed through the response map: %v", after.Info)
	}
}

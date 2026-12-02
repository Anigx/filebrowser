package fbhttp

import (
	"errors"
	"io/fs"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
)

type modifyRequest struct {
	What            string   `json:"what"`             // Answer to: what data type?
	Which           []string `json:"which"`            // Answer to: which fields?
	CurrentPassword string   `json:"current_password"` // Answer to: user logged password
	Proof           string   `json:"proof"`
}

func NewHandler(
	imgSvc ImgService,
	fileCache FileCache,
	uploadCache UploadCache,
	store *storage.Storage,
	server *settings.Server,
	assetsFs fs.FS,
) (http.Handler, error) {
	return NewHandlerWithSettings(imgSvc, fileCache, uploadCache, store, server, assetsFs, nil)
}

// NewHandlerWithSettings builds routes for staged startup settings. The caller
// must persist them before allowing any requests. Nil uses the stored settings.
func NewHandlerWithSettings(
	imgSvc ImgService,
	fileCache FileCache,
	uploadCache UploadCache,
	store *storage.Storage,
	server *settings.Server,
	assetsFs fs.FS,
	set *settings.Settings,
) (http.Handler, error) {
	var keyAuth *securityKeyAuth
	if store.SecurityKeys != nil {
		if set == nil {
			var err error
			set, err = store.Settings.Get()
			if err != nil {
				return nil, err
			}
		}
		if set.AuthMethod != auth.MethodJSONAuth {
			enrolled, err := store.SecurityKeys.Any()
			if err != nil {
				return nil, err
			}
			if enrolled {
				return nil, errors.New("enrolled security keys require JSON authentication")
			}
		} else if set.WebAuthnOrigin != "" {
			instance, err := auth.NewWebAuthn(set.WebAuthnOrigin)
			if err != nil {
				return nil, err
			}
			keyAuth = &securityKeyAuth{wa: instance, origin: instance.Config.RPOrigins[0], cache: newKeyChallengeCache()}
		}
	}
	server.Clean()
	server.CaseInsensitiveFs = files.CaseInsensitive(afero.NewOsFs(), server.Root)

	r := mux.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", `default-src 'self'; style-src 'unsafe-inline';`)
			next.ServeHTTP(w, r)
		})
	})
	index, static := getStaticHandlers(store, server, assetsFs)

	var auditRecorder *audit.Recorder
	if store.Audit != nil {
		auditRecorder = audit.NewRecorder(store.Audit)
	}

	downloads := newShareDownloads()
	monkey := func(fn handleFunc, prefix string) http.Handler {
		return handle(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
			d.keyAuth = keyAuth
			d.shareDownloads = downloads
			return fn(w, r, d)
		}, prefix, store, server, auditRecorder)
	}

	r.HandleFunc("/health", healthHandler)
	r.PathPrefix("/static").Handler(static)
	r.NotFoundHandler = index

	api := r.PathPrefix("/api").Subrouter()

	tokenExpirationTime := server.GetTokenExpirationTime(DefaultTokenExpirationTime)
	api.Handle("/login", monkey(loginHandler(tokenExpirationTime), ""))
	api.Handle("/signup", monkey(signupHandler, ""))
	api.Handle("/renew", monkey(renewHandler(tokenExpirationTime), ""))
	api.Handle("/logout", monkey(logoutHandler, "")).Methods("POST")
	if keyAuth != nil {
		keys := api.PathPrefix("/webauthn").Subrouter()
		keys.Handle("/login/method", monkey(keyAuth.guard(keyAuth.loginMethod, false), "")).Methods("POST")
		keys.Handle("/login/start", monkey(keyAuth.guard(keyAuth.loginStart, true), "")).Methods("POST")
		keys.Handle("/login/finish", monkey(keyAuth.guard(keyAuth.loginFinish(tokenExpirationTime), true), "")).Methods("POST")
		keys.Handle("/verify/start", monkey(keyAuth.guard(withUser(keyAuth.verifyStart), false), "")).Methods("POST")
		keys.Handle("/verify/finish", monkey(keyAuth.guard(withUser(keyAuth.verifyFinish), false), "")).Methods("POST")
		keys.Handle("/register/start", monkey(keyAuth.guard(withUser(keyAuth.registerStart), false), "")).Methods("POST")
		keys.Handle("/register/finish", monkey(keyAuth.guard(withUser(keyAuth.registerFinish), false), "")).Methods("POST")
		keys.Handle("/users/{id:[0-9]+}", monkey(keyAuth.guard(withSelfOrAdmin(keyAuth.list), false), "")).Methods("GET")
		keys.Handle("/users/{id:[0-9]+}/remove", monkey(keyAuth.guard(withSelfOrAdmin(keyAuth.remove), false), "")).Methods("POST")
		keys.Handle("/users/{id:[0-9]+}/fallback-password", monkey(keyAuth.guard(withSelfOrAdmin(keyAuth.setFallbackPassword), false), "")).Methods("POST")
	}

	users := api.PathPrefix("/users").Subrouter()
	users.Handle("", monkey(usersGetHandler, "")).Methods("GET")
	users.Handle("", monkey(userPostHandler, "")).Methods("POST")
	users.Handle("/{id:[0-9]+}", monkey(userPutHandler, "")).Methods("PUT")
	users.Handle("/{id:[0-9]+}", monkey(userGetHandler, "")).Methods("GET")
	users.Handle("/{id:[0-9]+}", monkey(userDeleteHandler, "")).Methods("DELETE")

	api.PathPrefix("/resources/recursive").Handler(monkey(resourceGetRecursiveHandler, "/api/resources/recursive")).Methods("GET")
	api.PathPrefix("/resources").Handler(monkey(resourceGetHandler, "/api/resources")).Methods("GET")
	api.PathPrefix("/resources").Handler(monkey(withUploadCacheLease(uploadCache, resourceDeleteHandler(fileCache, uploadCache)), "/api/resources")).Methods("DELETE")
	api.PathPrefix("/resources").Handler(monkey(withUploadCacheLease(uploadCache, resourcePostHandler(fileCache, uploadCache)), "/api/resources")).Methods("POST")
	api.PathPrefix("/resources").Handler(monkey(withUploadCacheLease(uploadCache, resourcePutHandler), "/api/resources")).Methods("PUT")
	api.PathPrefix("/resources").Handler(monkey(withUploadCacheLease(uploadCache, resourcePatchHandler(fileCache)), "/api/resources")).Methods("PATCH")

	api.PathPrefix("/tus").Handler(monkey(tusPostHandler(uploadCache), "/api/tus")).Methods("POST")
	api.PathPrefix("/tus").Handler(monkey(tusHeadHandler(uploadCache), "/api/tus")).Methods("HEAD", "GET")
	api.PathPrefix("/tus").Handler(monkey(tusPatchHandler(uploadCache), "/api/tus")).Methods("PATCH")
	api.PathPrefix("/tus").Handler(monkey(tusDeleteHandler(uploadCache), "/api/tus")).Methods("DELETE")

	api.PathPrefix("/usage").Handler(monkey(diskUsage, "/api/usage")).Methods("GET")

	api.Handle("/shares", monkey(shareListHandler, "")).Methods("GET")
	api.PathPrefix("/share").Handler(monkey(shareGetsHandler, "/api/share")).Methods("GET")
	api.PathPrefix("/share").Handler(monkey(sharePostHandler, "/api/share")).Methods("POST")
	api.PathPrefix("/share").Handler(monkey(shareDeleteHandler, "/api/share")).Methods("DELETE")

	api.Handle("/settings", monkey(settingsGetHandler, "")).Methods("GET")
	api.Handle("/settings", monkey(settingsPutHandler, "")).Methods("PUT")

	api.Handle("/audit", monkey(auditGetHandler, "")).Methods("GET")
	api.Handle("/audit/unread", monkey(auditUnreadHandler, "")).Methods("GET")
	api.Handle("/audit/seen", monkey(auditSeenHandler, "")).Methods("POST")
	api.Handle("/audit/export", monkey(auditExportHandler, "")).Methods("GET")

	api.PathPrefix("/raw").Handler(monkey(rawHandler, "/api/raw")).Methods("GET")
	api.PathPrefix("/preview/{size}/{path:.*}").
		Handler(monkey(previewHandler(imgSvc, fileCache, server.EnableThumbnails, server.ResizePreview), "/api/preview")).Methods("GET")
	api.PathPrefix("/command").Handler(monkey(commandsHandler, "/api/command")).Methods("GET")
	api.PathPrefix("/search").Handler(monkey(searchHandler, "/api/search")).Methods("GET")
	api.PathPrefix("/subtitle").Handler(monkey(subtitleHandler, "/api/subtitle")).Methods("GET")

	public := api.PathPrefix("/public").Subrouter()
	public.PathPrefix("/dl").Handler(monkey(publicDlHandler, "/api/public/dl/")).Methods("GET")
	public.PathPrefix("/dl").Handler(monkey(downloads.issueHandler, "/api/public/dl/")).Methods("POST")
	public.PathPrefix("/share").Handler(monkey(publicShareHandler, "/api/public/share/")).Methods("GET")

	return stripPrefix(server.BaseURL, r), nil
}

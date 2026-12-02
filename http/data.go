package fbhttp

import (
	"crypto/sha256"
	"log"
	"net/http"
	gopath "path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tomasen/realip"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/execgate"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/runner"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
)

type handleFunc func(w http.ResponseWriter, r *http.Request, d *data) (int, error)

type data struct {
	*runner.Runner
	settings    *settings.Settings
	server      *settings.Server
	store       *storage.Storage
	user        *users.User
	sessionID   string
	keyAuth     *securityKeyAuth
	authNoRenew bool
	raw         interface{}
	audit       *audit.Recorder
	// requestPrefix is the API route prefix stripped before the handler ran.
	// It is reattached when recording the request path so the audit log shows
	// the client-visible API path.
	requestPrefix string
	// shareHash identifies the public share through which the request was
	// made. Empty for regular authenticated requests.
	shareHash           string
	shareHasPassword    bool
	shareDownloads      *shareDownloads
	shareDownloadTicket string
	shareDownloadTarget [sha256.Size]byte

	// checkerPrefix is prepended to every path before evaluating rules. It is
	// set when the user's filesystem has been rebased onto a subdirectory (as
	// done for public shares), so that rules — which are relative to the user's
	// original scope — are still matched against the real path instead of the
	// rebased one. Empty for regular requests.
	checkerPrefix string
	// checkerRoot is the resolved share root when it differs from checkerPrefix.
	// Check both names so rules written against either tree still apply.
	checkerRoot string
	// checkerFs is the user's original filesystem when serving a rebased share.
	checkerFs afero.Fs
}

// Check implements rules.Checker.
func (d *data) Check(path string) bool {
	if d.user.HideDotfiles && rules.MatchHidden(d.rulePath(path)) {
		return false
	}

	return d.CheckRules(path)
}

// CheckRules reports whether the global and user rules allow path. Unlike
// Check, it ignores HideDotfiles: hiding dotfiles is a display preference, so
// it must not stop a user from operating on a tree that contains one.
func (d *data) CheckRules(path string) bool {
	if !d.checkRulePath(path) {
		return false
	}

	// An in-scope symlink can name a different virtual path than its lexical
	// spelling. Authorizing only the spelling would let /alias bypass a deny
	// rule for /protected/target. Check the resolved path as well when it maps
	// back into this filesystem's root. A target that does not exist yet is
	// resolved through its deepest existing ancestor, so creating or writing
	// below an alias is checked against the tree the object will land in.
	if resolved, ok := d.resolvedRulePath(path); ok && resolved != slashClean(path) {
		return d.checkRulePath(resolved)
	}

	return true
}

func (d *data) checkRulePath(path string) bool {
	return d.matchRules(d.rulePath(path)) &&
		(d.checkerRoot == "" || d.matchRules(gopath.Join(d.checkerRoot, slashClean(path))))
}

func (d *data) matchRules(path string) bool {
	allow := true
	var fs afero.Fs
	for _, ruleSet := range [][]rules.Rule{d.settings.Rules, d.user.Rules} {
		for _, rule := range ruleSet {
			if rule.Matches(path, false) {
				allow = rule.Allow
				continue
			}
			if rule.Regex || !rule.Matches(path, true) {
				continue
			}

			// Only inspect the filesystem when case can change the match, and
			// only the directories whose entries actually differ in case. A
			// global root flag cannot express mounts with different case modes.
			if fs == nil {
				fs = d.checkerFs
				if fs == nil {
					fs = d.user.Fs
				}
			}
			if fs == nil {
				continue
			}
			if files.RulePathCaseInsensitive(fs, rule.Path, path) {
				allow = rule.Allow
			}
		}
	}

	return allow
}

// resolvedRulePath returns the resolved virtual path for name below the current
// filesystem root. name does not have to exist: the deepest existing ancestor is
// resolved, following symlinks, and the components below it that do not exist
// yet are appended lexically. This is what makes a creation target below an
// in-scope symlink alias subject to the rules of the tree it will actually be
// created in. It intentionally ignores targets outside the root: their
// authorization is governed by the explicit FollowExternalSymlinks configuration
// and they cannot be represented by a user-scope rule path.
func (d *data) resolvedRulePath(name string) (string, bool) {
	base := files.BasePath(d.user.Fs)
	if base == nil {
		return "", false
	}

	root, err := filepath.EvalSymlinks(afero.FullBaseFsPath(base, "/"))
	if err != nil {
		return "", false
	}

	target := afero.FullBaseFsPath(base, name)
	var missing []string
	for {
		resolved, resolveErr := filepath.EvalSymlinks(target)
		if resolveErr == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			target = resolved
			break
		}

		parent := filepath.Dir(target)
		if parent == target {
			return "", false
		}
		missing = append(missing, filepath.Base(target))
		target = parent
	}

	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return slashClean(rel), true
}

// rulePath canonicalizes path into the form the rules are written in.
func (d *data) rulePath(path string) string {
	// Rules are written as "/"-separated virtual paths, but callers hand us
	// paths built by the OS as well as ones taken from the request: afero.Walk
	// and filepath.Join use "\" on Windows, where the filesystem also treats it
	// as a separator. Canonicalize first so the authorization decision does not
	// depend on which separator the caller happened to use.
	path = slashClean(path)

	// When the filesystem has been rebased (e.g. a public share rooted at a
	// subdirectory), the incoming path is relative to that root. Resolve it
	// back to the user's original scope before matching rules, otherwise rules
	// targeting paths below the share root would be silently bypassed.
	if d.checkerPrefix != "" {
		path = gopath.Join(d.checkerPrefix, path)
	}

	return path
}

func handle(fn handleFunc, prefix string, store *storage.Storage, server *settings.Server, recorders ...*audit.Recorder) http.Handler {
	var auditRecorder *audit.Recorder
	if len(recorders) != 0 {
		auditRecorder = recorders[0]
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range globalHeaders {
			w.Header().Set(k, v)
		}

		settings, err := store.Settings.Get()
		if err != nil {
			log.Fatalf("ERROR: couldn't get settings: %v\n", err)
			return
		}

		status, err := fn(w, r, &data{
			Runner:        &runner.Runner{Enabled: server.EnableExec && execgate.Available, Settings: settings},
			store:         store,
			settings:      settings,
			server:        server,
			audit:         auditRecorder,
			requestPrefix: prefix,
		})

		if status >= 400 || err != nil {
			clientIP := realip.FromRequest(r)
			log.Printf("%s: %v %s %v", r.URL.Path, status, clientIP, err)
		}

		if status != 0 {
			txt := http.StatusText(status)
			if status == http.StatusBadRequest && err != nil {
				txt += " (" + err.Error() + ")"
			}
			http.Error(w, strconv.Itoa(status)+" "+txt, status)
			return
		}
	})

	return stripPrefix(prefix, handler)
}

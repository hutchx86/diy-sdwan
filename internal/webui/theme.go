package webui

import "net/http"

// accentCookie stores a user's chosen UI accent colour. It is per-user (a
// browser cookie rather than server state) and purely cosmetic, so it is
// HttpOnly + SameSite=Lax with a one-year expiry. Missing or invalid values
// fall back to indigo, matching the diy-port and diy-key UIs.
const accentCookie = "sdwand_accent"

// accentThemes are the selectable accent names, in display order. Keep in
// sync with the .theme-* and .chip-* CSS classes in templates/layout.html.
var accentThemes = []string{"indigo", "turquoise", "green", "yellow", "pink"}

// accentName resolves the requesting user's accent from their cookie,
// defaulting to indigo when unset or unknown.
func accentName(r *http.Request) string {
	if c, err := r.Cookie(accentCookie); err == nil {
		for _, t := range accentThemes {
			if t == c.Value {
				return t
			}
		}
	}
	return "indigo"
}

// handleSetTheme stores the chosen accent in the user's cookie and returns to
// the page the picker was used from.
func (s *Server) handleSetTheme(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	accent := r.FormValue("accent")
	valid := false
	for _, t := range accentThemes {
		if t == accent {
			valid = true
			break
		}
	}
	if !valid {
		http.Error(w, "unknown accent colour", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     accentCookie,
		Value:    accent,
		Path:     "/",
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, redirectTarget(r), http.StatusFound)
}

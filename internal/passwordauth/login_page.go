package passwordauth

import (
	"fmt"
	"html"
)

// loginPage renders a minimal, self-contained login form, no dependency
// on internal/webui's templates (that package explicitly has "no opinion
// on auth", see its doc comment; this is the one auth backend that has to
// render something itself, since there's no external IdP UI to redirect
// to instead). Palette matches webui's dark blue/green theme by eye, not
// by importing it, small enough that duplicating a handful of CSS
// variables is simpler than wiring a shared stylesheet across a package
// boundary that otherwise has zero coupling.
const (
	msgBadCredentials  = "Incorrect username or password."
	msgTooManyAttempts = "Too many failed attempts. Try again later."
)

// loginPage renders the form with msg, one of the constants above, as an
// error banner. An empty msg shows none.
func loginPage(msg string) string {
	errBanner := ""
	if msg != "" {
		errBanner = `<div class="err">` + html.EscapeString(msg) + `</div>`
	}
	return fmt.Sprintf(`<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>diy-sdwan - log in</title>
<style>
  :root {
    --bg: #071019; --bg-2: #0a1c1a; --surface: #0e1d29; --border: #1c3646;
    --text: #e3f2ec; --muted: #7096a0; --accent: #22d3a5; --accent-text: #06231b;
  }
  * { box-sizing: border-box; }
  body {
    font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg) radial-gradient(ellipse 80%% 50%% at 50%% -10%%, var(--bg-2), var(--bg) 70%%) fixed;
    color: var(--text);
    min-height: 100vh;
    margin: 0;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    box-shadow: 0 6px 20px rgba(0,0,0,0.35);
    padding: 2rem 2.25rem;
    width: 100%%;
    max-width: 22rem;
  }
  .brand { font-weight: 700; font-size: 1.15rem; margin-bottom: 1.25rem; }
  .brand .dot { color: var(--accent); text-shadow: 0 0 8px rgba(34,211,165,0.6); }
  label { display: block; font-weight: 600; font-size: 0.85rem; margin: 0.9rem 0 0.3rem; }
  input {
    width: 100%%; font: inherit; padding: 0.55rem 0.65rem;
    border: 1px solid var(--border); border-radius: 7px;
    background: #0b1822; color: var(--text);
  }
  input:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
  button {
    margin-top: 1.4rem; width: 100%%; font: inherit; font-weight: 700; font-size: 0.9rem;
    padding: 0.6rem; border-radius: 999px; border: 1px solid var(--accent);
    background: var(--accent); color: var(--accent-text); cursor: pointer;
  }
  button:hover { opacity: 0.9; }
  .err {
    background: rgba(255,107,107,0.12); color: #ff6b6b; border: 1px solid rgba(255,107,107,0.35);
    border-radius: 8px; padding: 0.6rem 0.8rem; font-size: 0.85rem; margin-bottom: 0.75rem;
  }
  .source { margin-top: 1rem; font-size: 0.8rem; text-align: center; }
  .source a { color: var(--muted); text-decoration: none; }
  .source a:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="panel">
  <div class="brand"><span class="dot">●</span> diy-sdwan</div>
  %s
  <form method="post" action="/auth/login">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" autocomplete="username" autofocus required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Log in</button>
  </form>
  <p class="source"><a href="https://github.com/hutchx86/diy-sdwan">source</a></p>
</div>
</body>
</html>`, errBanner)
}

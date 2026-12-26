package hosted

import (
	"html/template"
	"net/http"
)

type question struct {
	Name, Host, Agent, Resource, Ask string
	Local                            bool
}

// The only pages here. They work without scripts and never ask for a password.
var pages = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Title}}</title>
<style>
:root { color-scheme: light dark; --bg: #f6f7f9; --card: #fff; --text: #14181f; --dim: #5b6472; --line: #dfe3e8; --go: #2f55d4; --warn: #8a5300 }
@media (prefers-color-scheme: dark) { :root { --bg: #0e1116; --card: #171b22; --text: #eceff4; --dim: #a0a9b8; --line: #2b313b; --go: #4166e0; --warn: #f0b45a } }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, sans-serif }
main { box-sizing: border-box; width: min(28rem, 100vw - 2rem); padding: 1.75rem; background: var(--card); border: 1px solid var(--line); border-radius: 14px }
h1 { font-size: 1.3rem; margin: 0 0 .75rem } p { margin: 0 0 1rem } dl { margin: 0 0 1.25rem; border-top: 1px solid var(--line) }
dl div { display: flex; gap: 1rem; padding: .6rem 0; border-bottom: 1px solid var(--line) } dt { width: 7rem; flex: none; color: var(--dim) } dd { margin: 0; overflow-wrap: anywhere; font-weight: 600 }
.warn { color: var(--warn) } form { display: flex; gap: .75rem } button { flex: 1; min-height: 44px; border-radius: 10px; border: 1px solid var(--line); background: none; color: inherit; font: inherit; font-weight: 600; cursor: pointer }
button[value=yes] { background: var(--go); border-color: var(--go); color: #fff } button:focus-visible { outline: 3px solid var(--go); outline-offset: 2px }
</style></head><body><main><h1>{{.Title}}</h1>
{{with .Text}}<p>{{.}}</p>{{end}}
{{with .Q}}<p>It will work as this agent, with the agent's tasks and limits. Everything it does is logged under your name.</p>
<dl><div><dt>Assistant</dt><dd>{{.Name}}</dd></div><div><dt>At</dt><dd>{{.Host}}</dd></div><div><dt>Agent</dt><dd>{{.Agent}}</dd></div>{{with .Resource}}<div><dt>Only for</dt><dd>{{.}}</dd></div>{{end}}</dl>
{{if .Local}}<p class="warn">This is a program on your computer. Any program there can claim this name. Go on only if you have just started it yourself.</p>{{else}}<p>Go on only if you have just started this in that assistant.</p>{{end}}
<form method="post" action="/consent"><input type="hidden" name="ask" value="{{.Ask}}"><button name="answer" value="no">Cancel</button><button name="answer" value="yes">Continue to sign-in</button></form>{{end}}
</main></body></html>`))

func page(w http.ResponseWriter, code int, title, text string, q *question) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	pages.Execute(w, map[string]any{"Title": title, "Text": text, "Q": q})
}

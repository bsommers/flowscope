package vuln_variant_3

import (
	"net/http"
	"text/template"
)

func RenderGreeting(w http.ResponseWriter, username string) {
	// GOLD: CWE-079
	tmpl := template.Must(template.New("greeting").Parse("<h1>Welcome, {{.}}</h1>"))
	tmpl.Execute(w, username)
}

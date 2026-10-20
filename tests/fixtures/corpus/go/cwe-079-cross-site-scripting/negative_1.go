package negative_1

import (
	"html/template"
	"net/http"
)

func RenderGreeting(w http.ResponseWriter, username string) {
	tmpl := template.Must(template.New("greeting").Parse("<h1>Welcome, {{.}}</h1>"))
	tmpl.Execute(w, username)
}

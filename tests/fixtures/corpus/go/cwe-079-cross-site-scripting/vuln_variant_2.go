package vuln_variant_2

import (
	"fmt"
	"net/http"
)

func RenderGreeting(w http.ResponseWriter, username string) {
	html := buildGreetingHTML(username)
	fmt.Fprint(w, html)
}

func buildGreetingHTML(username string) string {
	// GOLD: CWE-079
	return "<h1>Welcome, " + username + "</h1>"
}

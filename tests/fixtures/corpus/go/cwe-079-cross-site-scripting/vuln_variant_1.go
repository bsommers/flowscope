package vuln_variant_1

import (
	"fmt"
	"net/http"
)

func RenderGreeting(w http.ResponseWriter, username string) {
	// GOLD: CWE-079
	fmt.Fprintf(w, "<h1>Welcome, %s</h1>", username)
}

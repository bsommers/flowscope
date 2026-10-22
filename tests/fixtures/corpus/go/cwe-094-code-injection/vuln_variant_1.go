package vuln_variant_1

import (
	"io"
	"text/template"
)

func RunUserTemplate(w io.Writer, userTemplateSource string, data interface{}) error {
	// GOLD: CWE-094
	tmpl, err := template.New("user").Parse(userTemplateSource)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, data)
}

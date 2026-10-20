package vuln_variant_2

import (
	"io"
	"text/template"
)

func RunUserTemplate(w io.Writer, userTemplateSource string, data interface{}) error {
	tmpl, err := parseUserTemplate(userTemplateSource)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, data)
}

func parseUserTemplate(userTemplateSource string) (*template.Template, error) {
	// GOLD: CWE-094
	return template.New("user").Parse(userTemplateSource)
}

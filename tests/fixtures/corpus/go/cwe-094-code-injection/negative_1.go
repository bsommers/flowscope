package negative_1

import (
	"io"
	"text/template"
)

const fixedTemplateSource = "Hello, {{.Name}}!"

var fixedTemplate = template.Must(template.New("fixed").Parse(fixedTemplateSource))

func RunUserTemplate(w io.Writer, data interface{}) error {
	return fixedTemplate.Execute(w, data)
}

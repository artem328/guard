package server

import (
	"bytes"
	_ "embed"
	"html/template"
	"time"
)

var (
	//go:embed page.html.gotmpl
	tmplRaw string
)

var (
	tmpl = template.Must(template.New("page").Parse(tmplRaw))
)

func page(title, cssBlock string, getContent func() (string, error)) ([]byte, error) {
	var css string

	if cssBlock != "" {
		buf := bytes.NewBuffer(nil)
		if err := tmpl.ExecuteTemplate(buf, cssBlock, nil); err != nil {
			return nil, err
		}
		css = buf.String()
	}

	content, err := getContent()
	if err != nil {
		return nil, err
	}

	buf := bytes.NewBuffer(nil)
	err = tmpl.ExecuteTemplate(buf, "layout", map[string]any{
		"Title":   title,
		"Content": template.HTML(content),
		"CSS":     template.CSS(css),
	})

	return buf.Bytes(), err
}

func authPage(redirectURL, path string) ([]byte, error) {
	return page("Auth", "auth.css", func() (string, error) {
		buf := bytes.NewBuffer(nil)
		err := tmpl.ExecuteTemplate(buf, "auth.html", map[string]any{
			"Action":      path,
			"RedirectURL": redirectURL,
		})

		return buf.String(), err
	})
}

func sessionPage(login string, expiresAt time.Time, path string) ([]byte, error) {
	return page("Session", "session.css", func() (string, error) {
		buf := bytes.NewBuffer(nil)
		err := tmpl.ExecuteTemplate(buf, "session.html", map[string]any{
			"Action":    path,
			"Login":     login,
			"ExpiresAt": template.JSStr(expiresAt.UTC().Format(time.RFC3339)),
		})

		return buf.String(), err
	})
}

package negative_1

import (
	"errors"
	"io"
	"net/http"
	"net/url"
)

var allowedHosts = map[string]bool{"images.example.com": true, "cdn.example.com": true}

func FetchPreviewImage(userSuppliedURL string) (io.ReadCloser, error) {
	u, err := url.Parse(userSuppliedURL)
	if err != nil {
		return nil, err
	}
	if !allowedHosts[u.Hostname()] {
		return nil, errors.New("host not in allowlist: " + u.Hostname())
	}
	resp, err := http.Get(userSuppliedURL)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

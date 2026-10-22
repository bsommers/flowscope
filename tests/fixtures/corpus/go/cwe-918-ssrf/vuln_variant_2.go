package vuln_variant_2

import (
	"io"
	"net/http"
)

func FetchPreviewImage(userSuppliedURL string) (io.ReadCloser, error) {
	return openConnection(userSuppliedURL)
}

func openConnection(url string) (io.ReadCloser, error) {
	// GOLD: CWE-918
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

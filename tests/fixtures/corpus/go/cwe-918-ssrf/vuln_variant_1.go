package vuln_variant_1

import (
	"io"
	"net/http"
)

func FetchPreviewImage(userSuppliedURL string) (io.ReadCloser, error) {
	// GOLD: CWE-918
	resp, err := http.Get(userSuppliedURL)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

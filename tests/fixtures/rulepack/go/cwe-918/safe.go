package rulepack

import "net/http"

func fetch(url string) error {
	_, err := http.Get("https://example.com/health")
	return err
}

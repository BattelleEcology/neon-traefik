package neonapiratelimiter

import (
	"net/http"
	"slices"
	"strings"
)

// redactedValue replaces the sensitive values, as Traefik does in its traces and access logs.
const redactedValue = "REDACTED"

// credentialHeaders are the standard headers holding credentials.
var credentialHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization", "Set-Cookie"}

// sensitiveHeaders returns the canonical names of the headers holding credentials, including the
// given API token headers.
func sensitiveHeaders(tokenHeaders ...string) []string {
	headers := slices.Clone(credentialHeaders)
	for _, header := range tokenHeaders {
		if header != "" {
			headers = append(headers, http.CanonicalHeaderKey(header))
		}
	}
	slices.Sort(headers)
	return slices.Compact(headers)
}

// redactHeaders returns a copy of the headers, with the values of the sensitive headers redacted.
func redactHeaders(headers http.Header, sensitiveHeaders []string) http.Header {
	redacted := headers.Clone()
	for _, name := range sensitiveHeaders {
		if values, ok := redacted[name]; ok {
			redacted[name] = slices.Repeat([]string{redactedValue}, len(values))
		}
	}
	return redacted
}

// headerValues returns the values of the given headers.
func headerValues(headers http.Header, names []string) []string {
	var values []string
	for _, name := range names {
		values = append(values, headers.Values(name)...)
	}
	return values
}

// redactError returns the error with the sensitive values redacted from its message.
func redactError(err error, sensitiveValues ...string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	for _, value := range sensitiveValues {
		if value != "" {
			message = strings.ReplaceAll(message, value, redactedValue)
		}
	}
	if message == err.Error() {
		return err
	}
	return &redactedError{message: message, err: err}
}

// redactedError is an error with a redacted message, which still matches the original error.
type redactedError struct {
	message string
	err     error
}

func (e *redactedError) Error() string {
	return e.message
}

func (e *redactedError) Unwrap() error {
	return e.err
}

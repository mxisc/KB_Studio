package tokenauth

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Extract removes URL credentials before downstream handlers can echo them.
func Extract(r *http.Request) (token string, query bool, err error) {
	values, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil {
		u := *r.URL
		u.RawQuery = ""
		r.URL = &u
		r.RequestURI = u.RequestURI()
		return "", false, errors.New("invalid query")
	}
	tokens, query := values["token"]
	if query {
		values.Del("token")
		u := *r.URL
		u.RawQuery = values.Encode()
		r.URL = &u
		r.RequestURI = u.RequestURI()
	}
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) > 1 {
		return "", false, errors.New("ambiguous credential")
	}
	header := ""
	if len(authHeaders) == 1 {
		header = authHeaders[0]
	}
	if query {
		if len(tokens) != 1 || tokens[0] == "" || header != "" {
			return "", true, errors.New("ambiguous credential")
		}
		return tokens[0], true, nil
	}
	if header != "" {
		fields := strings.Fields(header)
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			return "", false, errors.New("invalid authorization")
		}
		return fields[1], false, nil
	}
	return "", false, nil
}

package embedding

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var numericCode = regexp.MustCompile(`^[0-9]{1,12}$`)
var siliconTrace = regexp.MustCompile(`^ti_[a-z0-9]{8,64}$`)

func responseError(resp *http.Response, apiKey string) error {
	message := fmt.Sprintf("embedding API returned HTTP %d", resp.StatusCode)
	var decoded struct {
		Code  json.RawMessage `json:"code"`
		Error struct {
			Code json.RawMessage `json:"code"`
		} `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&decoded) == nil {
		code := string(decoded.Code)
		if len(decoded.Error.Code) != 0 {
			code = string(decoded.Error.Code)
		}
		var text string
		if json.Unmarshal([]byte(code), &text) == nil {
			code = text
		}
		if numericCode.MatchString(code) && !strings.Contains(code, apiKey) {
			message += "; code=" + code
		}
	}
	// Never return an arbitrary provider message: it may echo credentials or
	// input. Only the provider's fixed trace-ID shape is allowed here.
	if trace := resp.Header.Get("x-siliconcloud-trace-id"); siliconTrace.MatchString(trace) && !strings.Contains(trace, apiKey) {
		message += "; trace=" + trace
	}
	return fmt.Errorf("%s", message)
}

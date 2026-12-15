// Package httpx builds the outbound HTTP client every plugin uses: TLS 1.2+,
// certificate checks on, no redirects (so credentials are never forwarded to
// another host), and bounded response sizes.
package httpx

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// NewClient returns a hardened client. allowSelfSigned must only be set for
// loopback hosts; config validation enforces that.
func NewClient(timeout time.Duration, allowSelfSigned bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil                                                                                      // a local dev tool should not silently route credentials through a proxy
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: allowSelfSigned} //nolint:gosec // loopback only, see config
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ErrTooLarge is returned when a response exceeds the limit.
var ErrTooLarge = errors.New("response too large")

// ReadLimited reads at most limit bytes of body, failing if there is more.
func ReadLimited(body io.Reader, limit int) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("%w (over %d bytes)", ErrTooLarge, limit)
	}
	return raw, nil
}

package eparakstssigner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/gmb-lib/go-platform-kit/broker"
)

// accessAuditPoster implements gdpr.Poster: it delivers one access record to the
// access-audit service authenticated as this service with a DPoP-bound service
// token (go-authbyte).
type accessAuditPoster struct {
	auth     *authclient.Client
	url      string
	audience string
	scope    string
}

// newAccessAuditPoster builds a Poster targeting baseURL's /v1/access-records.
func newAccessAuditPoster(ac *authclient.Client, baseURL, audience, scope string) *accessAuditPoster {
	return &accessAuditPoster{
		auth:     ac,
		url:      strings.TrimSuffix(baseURL, "/") + "/v1/access-records",
		audience: audience,
		scope:    scope,
	}
}

// Post delivers rec. A non-nil error means the record was NOT persisted (the
// gdpr client then buffers a routine record or fails a privileged one).
//
// ctx is a plain context, on the request path and from the outbox drainer alike:
// it carries the time limit of the post and, where there is a request behind it,
// the correlation id, which goes on the wire.
func (p *accessAuditPoster) Post(ctx context.Context, rec *broker.Envelope) error {
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}

	resp, err := p.auth.DoService(ctx, p.audience, p.scope, http.MethodPost, p.url, nil, body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("access-audit: POST %s returned %d", p.url, resp.StatusCode)
	}

	return nil
}

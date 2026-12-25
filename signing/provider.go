package signing

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"unicode"

	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
	"go.uber.org/zap"
	"go.yaml.in/yaml/v3"

	"github.com/signbyte/eparaksts-signer/signapi"
)

// What the provider refuses, and what a caller is told about it. This service is
// the only one that reads the provider's text: everything behind it branches on
// the code.

// Codes a caller is told when a signing or an archive timestamp fails.
const (
	CodeTimestampNotAuthorised = "err:signing:timestampNotAuthorised"
	CodeProviderRefused        = "err:signing:providerRefused"
	CodeSigningFailed          = "err:signing:failed"
	CodeUpstreamUnavailable    = "err:upstream:unavailable"
)

// Operations a provider message can be listed for.
const (
	providerArchive  = "archive"
	providerFinalize = "finalize"
	providerAny      = "any"
)

// maxProviderMessage is the most characters of the provider's message passed on.
const maxProviderMessage = 500

// ProviderMessage gives a code to a refusal of one operation whose message
// contains a text.
type ProviderMessage struct {
	Operation string `yaml:"operation"`
	Contains  string `yaml:"contains"`
	Code      string `yaml:"code"`
}

// builtinProviderMessages are the messages known without any configuration.
var builtinProviderMessages = []ProviderMessage{
	{Operation: providerFinalize, Contains: "possible test environment signature", Code: CodeTimestampNotAuthorised},
}

// LoadProviderMessages reads a deployment's own message list, a YAML sequence of
// {operation, contains, code}; an empty path means there is none. A file that
// cannot be read, does not parse or has an entry that could not work is an error:
// the service does not start on it.
func LoadProviderMessages(path string) ([]ProviderMessage, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signing: provider messages: %w", err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var list []ProviderMessage
	if err := dec.Decode(&list); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("signing: provider messages %s: %w", path, err)
	}
	// A second document would be silently ignored, so it is refused.
	var more any
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("signing: provider messages %s: only one YAML document is read", path)
	}

	for i, m := range list {
		switch m.Operation {
		case providerArchive, providerFinalize, providerAny:
		default:
			return nil, fmt.Errorf("signing: provider messages %s: entry %d: operation must be archive, finalize or any, not %q", path, i+1, m.Operation)
		}
		if strings.TrimSpace(m.Contains) == "" {
			return nil, fmt.Errorf("signing: provider messages %s: entry %d: contains is empty", path, i+1)
		}
		// The signing domain only: the services in front pass the provider's message
		// on to the person for a code of this domain and for no other.
		if code, ok := pkerrors.ParseCode(m.Code); !ok || code.Domain != "signing" {
			return nil, fmt.Errorf("signing: provider messages %s: entry %d: code must be err:signing:reason, not %q", path, i+1, m.Code)
		}
	}

	return list, nil
}

// providerCode finds the code for a refusal: the deployment's entries first, then
// the built-in ones. mapped is false when no entry matches.
func providerCode(own []ProviderMessage, operation, message string) (code string, mapped bool) {
	for _, list := range [][]ProviderMessage{own, builtinProviderMessages} {
		for _, m := range list {
			if (m.Operation == operation || m.Operation == providerAny) && strings.Contains(message, m.Contains) {
				return m.Code, true
			}
		}
	}

	return CodeProviderRefused, false
}

// Refusal is the provider's definitive rejection (a 4xx) of what was sent to it.
// Code and Message are safe to pass to a caller; the cause it wraps is not, and
// is for the log.
type Refusal struct {
	Code string
	// Message is the provider's own message without control characters, cut to
	// maxProviderMessage characters; empty when it sent none.
	Message string
	cause   error
}

func (r *Refusal) Error() string { return r.cause.Error() }

// Unwrap returns the provider error.
func (r *Refusal) Unwrap() error { return r.cause }

func cleanProviderMessage(s string) string {
	out := make([]rune, 0, min(len(s), maxProviderMessage))
	for _, c := range s {
		if unicode.IsControl(c) {
			continue
		}
		if len(out) == maxProviderMessage {
			break
		}
		out = append(out, c)
	}

	return string(out)
}

// noVerdict reports a 4xx that says nothing about the document: this service's
// own credentials, a timeout or a limit on calls.
func noVerdict(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusProxyAuthRequired, http.StatusRequestTimeout,
		http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}

	return false
}

// classifyUpstream turns a SignAPI 4xx into a Refusal. A 5xx, a transport error
// and a 4xx that says nothing about the document stay as they are, so an outage
// is never reported as a refusal. A refusal no entry matches is logged, so the
// list can be extended.
func (o *Orchestrator) classifyUpstream(operation, correlationID string, err error) error {
	var ae *signapi.APIError
	if !errors.As(err, &ae) || !ae.ClientError() || noVerdict(ae.Status) {
		return err
	}

	message := cleanProviderMessage(ae.Message)
	code, mapped := providerCode(o.cfg.ProviderMessages, operation, ae.Message)
	if !mapped {
		o.log.Warn("provider refusal is not in the message list",
			zap.String("operation", operation),
			zap.Int("status", ae.Status),
			zap.String("correlation_id", correlationID),
			zap.String("provider_message", message))
	}

	return &Refusal{Code: code, Message: message, cause: err}
}

// unanswered reports that the SignAPI gave no verdict: a 5xx, a status that says
// nothing about the document, or no answer at all.
func unanswered(err error) bool {
	var ae *signapi.APIError
	if errors.As(err, &ae) {
		return ae.Status >= 500 || noVerdict(ae.Status)
	}
	var ne net.Error

	return errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF)
}

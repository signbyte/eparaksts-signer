// Package outbound builds the context a call to the provider is made on.
package outbound

import (
	"context"

	"azugo.io/azugo"
)

// Context strips cancellation from ctx while keeping its values (the trace
// span). A request's context is a pooled object the framework reuses for later
// requests, and net/http may still hold the context it was given after the
// handler returns (a dial, a cancellation watcher), so nothing of the request is
// handed on: the values answer while the request runs and nothing after it. The
// client's own timeout still bounds the call.
func Context(ctx context.Context) context.Context {
	if req := azugo.RequestContext(ctx); req != nil {
		return context.WithoutCancel(req.Unpooled())
	}

	return context.WithoutCancel(ctx)
}

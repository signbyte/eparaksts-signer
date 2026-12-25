// Package response holds the outbound response DTOs for the eParaksts Signing
// Service API.
package response

// Error is the per-document sub-status carried inside a (successful) status
// response when one document in a batch failed while others succeeded. It is not
// an error response envelope — those are the uniform problem+json rendered by the
// platform error handler.
type Error struct {
	// Code is err:domain:reason.
	Code string `json:"code"`
	// Message is the signing provider's own message; empty when the failure was
	// not its refusal, or it sent none.
	Message string `json:"message"`
}

// Authorization is the redirect action returned by remote flows.
type Authorization struct {
	Type         string `json:"type"` // "redirect"
	AuthorizeURL string `json:"authorizeUrl"`
	ExpiresIn    int    `json:"expiresIn,omitempty"`
}

// PrepareDocumentRef is the per-document element of a prepare response. For eid it
// carries the digest to sign; for remote flows only the id.
type PrepareDocumentRef struct {
	DocumentID      string `json:"documentId"`
	Digest          string `json:"digest,omitempty"`
	DigestAlgorithm string `json:"digestAlgorithm,omitempty"`
}

// Prepare is the /prepare response.
type Prepare struct {
	JobID         string               `json:"jobId"`
	Flow          string               `json:"flow"`
	State         string               `json:"state"`
	Authorization *Authorization       `json:"authorization,omitempty"`
	SignAlgorithm string               `json:"signAlgorithm,omitempty"`
	Documents     []PrepareDocumentRef `json:"documents,omitempty"`
}

// Accepted is the /signatures (eid submit) 202 response.
type Accepted struct {
	JobID string `json:"jobId"`
	Flow  string `json:"flow"`
	State string `json:"state"`
}

// StatusDocument is the per-document element of a status response.
type StatusDocument struct {
	DocumentID  string `json:"documentId"`
	State       string `json:"state"`
	DownloadURL string `json:"downloadUrl,omitempty"`
	// DocumentHash is the SHA-256 (base64) of the file the job was given to sign,
	// or the hash sent in its place; left out when unknown.
	DocumentHash string `json:"documentHash,omitempty"`
	Error        *Error `json:"error,omitempty"`
}

// Status is the /status response.
type Status struct {
	JobID               string           `json:"jobId"`
	Flow                string           `json:"flow"`
	State               string           `json:"state"`
	VerificationCode    string           `json:"verificationCode,omitempty"`    // eidScan
	VerificationMessage string           `json:"verificationMessage,omitempty"` // eidScan — the device prompt, for code+text matching
	SigningDeadline     int64            `json:"signingDeadline,omitempty"`     // eidScan (epoch ms)
	Documents           []StatusDocument `json:"documents"`
	UpdatedAt           string           `json:"updatedAt"`
}

// Info is the /info response: what this deployment offers.
type Info struct {
	// Flows are the signing flows this deployment runs, in display order. A flow
	// missing here is refused by prepare.
	Flows []InfoFlow `json:"flows"`
}

// InfoFlow is one signing flow a deployment runs.
type InfoFlow struct {
	// Name is the flow's `?flow=` value.
	Name string `json:"name"`
}

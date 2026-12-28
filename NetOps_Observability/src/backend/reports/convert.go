// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package reports

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"time"
)

// convert.go: the one call to the PDF sidecar, used by the report scheduler and the case
// report. A short bounded retry covers a browser that is restarting. It does not cover a
// browser started by a request that was then cancelled, which refuses every document for 20 s:
// the deployment starts the browser with the sidecar (tests/test_pdf_service_start.py).

const (
	pdfAttempts = 3
	pdfMaxBytes = 64 << 20
	// The sidecar's own limit is 30 s for one document, waiting for its browser included.
	pdfParallel = 2
)

var errPDFBusy = errors.New("the PDF renderer is busy")

// Converter sends documents to the sidecar: two at a time, three attempts each.
type Converter struct {
	slots chan struct{}
	wait  time.Duration // before the second attempt; the third waits twice as long
}

// NewConverter returns a converter. One is shared by every caller of a process.
func NewConverter() *Converter {
	return &Converter{slots: make(chan struct{}, pdfParallel), wait: 500 * time.Millisecond}
}

// Convert posts one multipart body and returns the PDF. It stops when ctx ends: a reader who
// closed the page leaves no work behind.
func (c *Converter) Convert(ctx context.Context, client *http.Client, url, contentType string, body []byte) ([]byte, error) {
	if c == nil {
		c = NewConverter() // a caller with nothing to share
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", errPDFBusy, ctx.Err())
	}
	var last error
	for i := range pdfAttempts {
		if i > 0 {
			pause := c.wait << (i - 1)
			pause += time.Duration(rand.Int64N(int64(pause)/2 + 1)) // #nosec G404 -- jitter, not a secret
			select {
			case <-time.After(pause):
			case <-ctx.Done():
				return nil, errors.Join(ctx.Err(), last)
			}
		}
		pdf, again, err := convertOnce(ctx, client, url, contentType, body)
		if err == nil {
			return pdf, nil
		}
		last = err
		if !again || ctx.Err() != nil {
			return nil, last
		}
	}
	return nil, fmt.Errorf("after %d attempts: %w", pdfAttempts, last)
}

// convertOnce reports whether another attempt can help: a refused document cannot be fixed by
// sending it again.
func convertOnce(ctx context.Context, client *http.Client, url, contentType string, body []byte) (pdf []byte, again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("pdf sidecar returned %d", resp.StatusCode)
	}
	pdf, err = io.ReadAll(io.LimitReader(resp.Body, pdfMaxBytes+1))
	switch {
	case err != nil:
		return nil, true, err
	case len(pdf) > pdfMaxBytes:
		return nil, false, errors.New("the PDF is larger than 64 MB")
	case !bytes.HasPrefix(pdf, []byte("%PDF-")):
		return nil, true, errors.New("the PDF renderer did not return a PDF")
	}
	return pdf, false, nil
}

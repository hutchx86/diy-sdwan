package websession

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func multipartUpload(t *testing.T, fileSize int) (*http.Request, *countingReader) {
	t.Helper()
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	if err := m.WriteField("csrf_token", "tok"); err != nil {
		t.Fatal(err)
	}
	f, err := m.CreateFormFile("bundle", "x.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, fileSize)); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	body := &countingReader{r: &b}
	r := httptest.NewRequest(http.MethodPost, "/import", body)
	r.Header.Set("Content-Type", m.FormDataContentType())
	return r, body
}

// The CSRF check reads the body before any handler can limit it, so it has to
// apply the limit itself.
func TestValidateCSRF_LimitsMultipartBody(t *testing.T) {
	r, body := multipartUpload(t, 4*MaxUploadBytes)
	if ValidateCSRF(r, Session{CSRF: "tok"}) {
		t.Error("an oversized upload passed the CSRF check")
	}
	if body.n > MaxUploadBytes+1 {
		t.Errorf("read %d bytes, want at most %d", body.n, MaxUploadBytes+1)
	}
}

// The largest bundle the import handler accepts must still get through.
func TestValidateCSRF_AllowsFullSizeBundle(t *testing.T) {
	r, _ := multipartUpload(t, 8<<20)
	if !ValidateCSRF(r, Session{CSRF: "tok"}) {
		t.Error("an 8 MiB upload failed the CSRF check")
	}
}

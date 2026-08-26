package limits

import (
	"errors"
	"io"
)

var ErrTooLarge = errors.New("resource_limit_exceeded")

type Reader struct {
	r         io.Reader
	remaining int64
}

func NewReader(r io.Reader, max int64) *Reader { return &Reader{r: r, remaining: max} }
func (r *Reader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, e := r.r.Read(p)
	r.remaining -= int64(n)
	if e == io.EOF && r.remaining < 0 {
		return n, ErrTooLarge
	}
	return n, e
}
func (r *Reader) Remaining() int64 { return r.remaining }
func CheckSize(n uint64, max uint64) error {
	if n > max {
		return ErrTooLarge
	}
	return nil
}

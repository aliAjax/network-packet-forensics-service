package domain

import "fmt"

type ErrorCode string

const (
	ErrInvalid  ErrorCode = "invalid_request"
	ErrNotFound ErrorCode = "not_found"
	ErrConflict ErrorCode = "conflict"
	ErrLimit    ErrorCode = "resource_limit_exceeded"
	ErrSealed   ErrorCode = "case_sealed"
)

type DomainError struct {
	Code    ErrorCode
	Message string
	Detail  map[string]any
}

func (e DomainError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return string(e.Code)
}
func NewError(code ErrorCode, msg string) DomainError { return DomainError{Code: code, Message: msg} }
func IsCode(err error, code ErrorCode) bool           { d, ok := err.(DomainError); return ok && d.Code == code }

package main

import (
	"errors"
	"fmt"
	"syscall"
	"time"
)

type helloStepError struct {
	step  string
	cause error
}

func (e *helloStepError) Error() string {
	if e.step == "unlock-decrypt" || e.step == "verify-decrypt" {
		return errHelloUnwrap.Error()
	}
	return e.cause.Error()
}
func (e *helloStepError) Unwrap() error      { return e.cause }
func helloStep(step string, err error) error { return &helloStepError{step, err} }

// Never format the error itself: provider and filesystem errors may include identifiers.
func helloDiagnosticLine(step string, err error) string {
	var sub *helloStepError
	if errors.As(err, &sub) {
		step = sub.step
	}
	switch step {
	case "revoke", "remove-open-provider", "remove-open", "remove-delete", "cleanup", "identity", "create-key", "publish", "unlock", "hook", "create-open-provider", "create-persisted-key", "create-length", "create-export-policy", "create-key-usage", "create-policy", "create-context", "create-finalize", "create-encrypt", "create-close", "verify-open-provider", "verify-open", "verify-export-policy", "verify-key-usage", "verify-policy", "verify-context", "verify-gesture", "verify-decrypt", "unlock-open-provider", "unlock-open", "unlock-export-policy", "unlock-key-usage", "unlock-policy", "unlock-context", "unlock-gesture", "unlock-decrypt":
	default:
		step = "unknown"
	}
	line := time.Now().UTC().Format(time.RFC3339) + " step=" + step
	var status syscall.Errno
	if errors.As(err, &status) {
		line += fmt.Sprintf(" status=0x%08X", uint32(status))
	}
	return line + "\n"
}

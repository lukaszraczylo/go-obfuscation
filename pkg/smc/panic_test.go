package smc

import (
	"bytes"
	"testing"
)

func TestExecuteFuncReportsPanic(t *testing.T) {
	if err := ExecuteFunc(func() { panic("boom") }, []byte("k")); err == nil {
		t.Error("a panicking function looks successful")
	}
}

func TestExecuteKeepsCallerPayload(t *testing.T) {
	payload := []byte{1, 2, 3, 4}
	if err := Execute(payload, []byte("k")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, []byte{1, 2, 3, 4}) {
		t.Errorf("payload destroyed: %v", payload)
	}
}

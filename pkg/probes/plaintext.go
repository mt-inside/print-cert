package probes

import (
	"net/http"

	"github.com/mt-inside/print-cert/pkg/state"

	"github.com/mt-inside/http-log/pkg/bios"
	"github.com/mt-inside/http-log/pkg/output"
)

func buildPlaintextClient(
	s output.TtyStyler,
	b bios.Bios,
	requestData *state.RequestData,
	rtData *state.RoundTripData,
	responseData *state.ResponseData,
) *http.Client {
	t := &http.Transport{
		DialContext:           getDialContext(s, b, requestData, responseData),
		ResponseHeaderTimeout: requestData.Timeout,
		DisableCompression:    true,
	}

	if !requestData.HttpForce11 {
		// Plaintext h2 with prior knowledge: just sends h2 frames; doesn't do `Upgrade: h2c`
		var protos http.Protocols
		protos.SetUnencryptedHTTP2(true)
		t.Protocols = &protos
		t.HTTP2 = &http.HTTP2Config{
			PingTimeout:      requestData.Timeout,
			WriteByteTimeout: requestData.Timeout,
		}
	}

	c := &http.Client{
		Transport: t,
	}

	c.CheckRedirect = getCheckRedirect(s, b, requestData, responseData)

	return c
}

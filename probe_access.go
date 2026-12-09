package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {
	if access.Token != "" {
		if access.Login != "" || access.Password != "" {
			return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.subreg.cz/domains", nil)
		if err != nil {
			return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
		}
		request.Header.Set("Authorization", "Bearer "+string(access.Token))
		request.Header.Set("Accept", "application/json")
		response, err := accesschecker.HTTPClient().Do(request)
		if err != nil {
			return accesschecker.Finish(err, 0, "", nil)
		}
		defer response.Body.Close()
		if response.StatusCode/100 != 2 {
			return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
		}
		var body struct {
			Value []json.RawMessage `json:"domains"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != nil) {
			return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
		}
		return accesschecker.Passed(nil)
	}
	if access.Login == "" || access.Password == "" {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	var body bytes.Buffer
	body.WriteString(`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><p:Login xmlns:p="http://subreg.cz/types"><login>`)
	if err := xml.EscapeText(&body, []byte(access.Login)); err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	body.WriteString("<" + "/login><password>")
	if err := xml.EscapeText(&body, []byte(access.Password)); err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	body.WriteString(`</password></p:Login></soap:Body></soap:Envelope>`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://subreg.cz/soap/cmd.php?soap_format=1", &body)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("SOAPAction", `"http://subreg.cz/wsdl#Login"`)
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var reply struct {
		Status  string `xml:"Body>Login_Container>response>status"`
		Session string `xml:"Body>Login_Container>response>data>ssid"`
	}
	if err := xml.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&reply); err != nil ||
		reply.Status != "ok" || reply.Session == "" {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}

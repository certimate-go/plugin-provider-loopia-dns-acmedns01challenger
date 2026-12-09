package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/loopia"
)

const (
	providerType = "loopia-dns"
	accessType   = "loopia-dns"
)

type accessConfig struct {
	ApiUser     setting `json:"apiUser"`
	ApiPassword setting `json:"apiPassword"`
}

func (c accessConfig) validate() error {
	if c.ApiUser == "" {
		return fmt.Errorf("DNS access config requires %s", "apiUser")
	}
	if c.ApiPassword == "" {
		return fmt.Errorf("DNS access config requires %s", "apiPassword")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	ApiUrl      setting `json:"apiUrl"`
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"LOOPIA_API_USER":     string(access.ApiUser),
		"LOOPIA_API_PASSWORD": string(access.ApiPassword),
		"LOOPIA_API_URL":      string(opts.ApiUrl),
		"LOOPIA_HTTP_TIMEOUT": string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["LOOPIA_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}

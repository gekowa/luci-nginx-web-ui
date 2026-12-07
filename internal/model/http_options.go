package model

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

type HTTPParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// NormalizeHTTPParam accepts only values that can be emitted as a single safe nginx token.
func NormalizeHTTPParam(p HTTPParam) (HTTPParam, error) {
	invalid := errors.New("unsupported or invalid HTTP parameter")
	switch p.Name {
	case "proxy_buffering":
		if p.Value == "on" || p.Value == "off" {
			return p, nil
		}
		return HTTPParam{}, invalid
	case "proxy_read_timeout", "proxy_connect_timeout", "proxy_send_timeout", "client_max_body_size":
	default:
		return HTTPParam{}, invalid
	}
	if len(p.Value) < 2 || len(p.Value) > 12 {
		return HTTPParam{}, invalid
	}
	digits := p.Value[:len(p.Value)-1]
	if strings.Trim(digits, "0123456789") != "" {
		return HTTPParam{}, invalid
	}
	n, e := strconv.ParseUint(digits, 10, 32)
	if e != nil || n == 0 {
		return HTTPParam{}, invalid
	}
	unit := p.Value[len(digits)]
	if p.Name == "client_max_body_size" {
		if unit != 'm' && unit != 'M' || n > 65536 {
			return HTTPParam{}, invalid
		}
		p.Value = strconv.FormatUint(n, 10) + "m"
	} else {
		switch unit {
		case 's':
		case 'm':
			n *= 60
		case 'h':
			n *= 3600
		default:
			return HTTPParam{}, invalid
		}
		if n > 86400 {
			return HTTPParam{}, invalid
		}
		p.Value = strconv.FormatUint(n, 10) + "s"
	}
	return p, nil
}
func validateParams(params []HTTPParam) error {
	if len(params) > 5 {
		return errors.New("too many HTTP parameters")
	}
	for i, p := range params {
		if _, e := NormalizeHTTPParam(p); e != nil {
			return e
		}
		for _, prev := range params[:i] {
			if prev.Name == p.Name {
				return errors.New("duplicate HTTP parameter")
			}
		}
	}
	return nil
}
func canonicalParams(params []HTTPParam) []HTTPParam {
	params = slices.Clone(params)
	for i, p := range params {
		params[i], _ = NormalizeHTTPParam(p)
	}
	return params
}

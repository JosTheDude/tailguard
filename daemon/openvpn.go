package main

import (
	"errors"
	"io"
)

const (
	ovpnTun  = "utun8470"
	ovpnMark = "# Added by Tailguard for OpenVPN\n"
)

type ovpnProfile struct{}
type openvpn struct{}

var errTODO = errors.New("TODO")

func openvpnEvent(w io.Writer) error                    { return errTODO }
func (e *Engine) importOpenVPN(name, text string) error { return errTODO }
func (e *Engine) useOpenVPN(name string) error          { return errTODO }
func (e *Engine) deleteOpenVPN(name string) error       { return errTODO }
func (e *Engine) startOpenVPN(user, password, code string) error {
	return errTODO
}
func (e *Engine) answerOpenVPN(text string) error { return errTODO }
func (e *Engine) stopOpenVPN()                    {}
func (e *Engine) routeOpenVPN()                   {}
func (e *Engine) openvpnStatus(s *Status)         { s.OpenVPNProfiles = []OpenVPNProfile{} }

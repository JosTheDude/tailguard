package main

// warpName is WARP's entry in Config.Profiles. It takes WireGuard's place, because only one can carry public traffic.
// The app can also import a profile under this name, for when Cloudflare refuses to register this Mac.
const warpName = "Cloudflare WARP"

// warpAccount is this Mac's registration, kept to delete it again.
type warpAccount struct{ ID, Token string }

func (e *Engine) turnWARP(on bool) error { return errTODO }
func (e *Engine) deleteWARP() error      { return errTODO }
func (c *Config) leaveWARP()             {}
func (e *Engine) warpStatus(s *Status)   {}

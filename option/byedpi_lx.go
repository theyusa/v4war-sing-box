package option

// ByeDPIOutboundOptions is the native CIADPI strategy configuration.
// Listener and process management are owned by the core and therefore absent.
type ByeDPIOutboundOptions struct {
	DialerOptions
	Args string `json:"args,omitempty"`
}

package netproxy

import "fmt"

const maxDialerUnwrapDepth = 32

type TransportCacheNamespaceProvider interface {
	TransportCacheNamespace() string
}

type DialerUnwrapper interface {
	UnwrapDialer() Dialer
}

// DialerIdentity returns a stable per-instance identity of the dialer that
// sits below a cached transport (the chain the transport dials through).
// Process-wide transport caches are keyed by destination; two nodes that
// reach the same destination through different chains must not share one
// connection, so the key carries this identity as well. The instance stays
// alive as long as the cache entry (the cached dialer closure captures it),
// so the value cannot be reused by another dialer meanwhile. The identity is
// the interface's pointer, so it distinguishes pointer-typed dialers (every
// dialer in this repository); zero-sized value dialers share one identity.
func DialerIdentity(d Dialer) string {
	if d == nil {
		return ""
	}
	return fmt.Sprintf("%p", d)
}

func TransportCacheNamespace(d Dialer) string {
	for depth := 0; depth < maxDialerUnwrapDepth && d != nil; depth++ {
		if provider, ok := d.(TransportCacheNamespaceProvider); ok {
			if namespace := provider.TransportCacheNamespace(); namespace != "" {
				return namespace
			}
		}
		unwrapper, ok := d.(DialerUnwrapper)
		if !ok {
			return ""
		}
		d = unwrapper.UnwrapDialer()
	}
	return ""
}

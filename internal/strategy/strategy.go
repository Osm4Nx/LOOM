package strategy

import (
	"time"

	"loom/internal/proxy"
)

// DefaultStrategies returns the ordered 15-tier pure user-space DPI bypass ladder,
// including first-packet TLS header splits and paced multi-record splits for harsh ISP DPI.
func DefaultStrategies() []proxy.StrategySpec {
	return []proxy.StrategySpec{
		{
			Name:        "tlsrec_sni_mid",
			Kind:        proxy.SplitTLSRecSNIMid,
			SeparateTCP: false,
			InterDelay:  0,
		},
		{
			Name:        "tcp_split2_tlsrec_sni",
			Kind:        proxy.SplitTLSRecSNIPlus1,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
			TCPSplitPos: 2,
		},
		{
			Name:        "tcp_split3_tlsrec_sni",
			Kind:        proxy.SplitTLSRecSNIPlus1,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
			TCPSplitPos: 3,
		},
		{
			Name:        "tcp_split2_raw",
			Kind:        proxy.SplitDirect,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
			TCPSplitPos: 2,
		},
		{
			Name:        "tcp_split1_tlsrec_sni",
			Kind:        proxy.SplitTLSRecSNIPlus1,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
			TCPSplitPos: 1,
		},
		{
			Name:        "tlsrec_sni_plus_tcp",
			Kind:        proxy.SplitTLSRecSNIMid,
			SeparateTCP: true,
			InterDelay:  3 * time.Millisecond,
		},
		{
			Name:        "tlsrec_1byte_sni_tcp",
			Kind:        proxy.SplitTLSRec1AndSNI,
			SeparateTCP: true,
			InterDelay:  3 * time.Millisecond,
		},
		{
			Name:        "tlsrec_pos1_tcp_split",
			Kind:        proxy.SplitTLSRecPos1TCPSplit,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
		},
		{
			Name:        "tlsrec_multi_small",
			Kind:        proxy.SplitTLSRecMultiSmall,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
		},
		{
			Name:        "tlsrec_sni_chop_tcp",
			Kind:        proxy.SplitTLSRecSNIChop,
			SeparateTCP: true,
			InterDelay:  6 * time.Millisecond,
		},
		{
			Name:        "tcp_split_sni_mid",
			Kind:        proxy.SplitTCPSNIMid,
			SeparateTCP: true,
			InterDelay:  4 * time.Millisecond,
		},
		{
			Name:        "tcp_split_1byte",
			Kind:        proxy.SplitTCPFirstByte,
			SeparateTCP: true,
			InterDelay:  5 * time.Millisecond,
		},
		{
			Name:        "tcp_split_2byte_multi",
			Kind:        proxy.SplitTCPMulti,
			SeparateTCP: true,
			InterDelay:  5 * time.Millisecond,
		},
		{
			Name:        "tlsrec_1byte_and_sni",
			Kind:        proxy.SplitTLSRec1AndSNI,
			SeparateTCP: true,
			InterDelay:  8 * time.Millisecond,
		},
		{
			Name:        "direct_doh",
			Kind:        proxy.SplitDirect,
			SeparateTCP: false,
			InterDelay:  0,
		},
	}
}

// FindByName looks up a strategy by name within list (or DefaultStrategies if list is empty).
func FindByName(name string, list []proxy.StrategySpec) (proxy.StrategySpec, bool) {
	if len(list) == 0 {
		list = DefaultStrategies()
	}
	for _, s := range list {
		if s.Name == name {
			return s, true
		}
	}
	return proxy.StrategySpec{}, false
}

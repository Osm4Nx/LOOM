package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	TypeA          uint16 = 1
	TypeCNAME      uint16 = 5
	TypeAAAA       uint16 = 28
	ClassIN        uint16 = 1
	RcodeSuccess   uint8  = 0
	RcodeNameError uint8  = 3
)

var (
	errInvalidDomain = errors.New("dns: invalid domain name")
	errTruncatedMsg  = errors.New("dns: truncated wire message")
	errInvalidName   = errors.New("dns: invalid or cyclic compression pointer")
)

// buildQuery encodes a standard RFC 1035 / RFC 8484 DNS query packet for domain and qtype.
func buildQuery(domain string, qtype uint16) ([]byte, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" || len(domain) > 253 {
		return nil, errInvalidDomain
	}

	labels := strings.Split(domain, ".")
	// 12B header + labels (1B length + label each) + 1B root + 4B QTYPE/QCLASS
	pkt := make([]byte, 0, 12+len(domain)+2+4)

	// Header: ID=0 (recommended by RFC 8484), Flags=0x0100 (RD=1), QDCOUNT=1.
	pkt = append(pkt,
		0x00, 0x00,
		0x01, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
	)

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, errInvalidDomain
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00) // root terminator

	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], ClassIN)
	pkt = append(pkt, tail[:]...)

	return pkt, nil
}

// parseResponse decodes an RFC 1035 DNS wire response, returning IPv4/IPv6 addresses,
// the minimum TTL across returned IP records, and the response RCODE.
func parseResponse(pkt []byte) (addrs []netip.Addr, minTTL uint32, rcode uint8, err error) {
	if len(pkt) < 12 {
		return nil, 0, 0, errTruncatedMsg
	}

	rcode = pkt[3] & 0x0F
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	for range qdCount {
		next, err := skipName(pkt, off)
		if err != nil {
			return nil, 0, rcode, err
		}
		if next+4 > len(pkt) {
			return nil, 0, rcode, errTruncatedMsg
		}
		off = next + 4 // QTYPE (2) + QCLASS (2)
	}

	hasTTL := false
	for range anCount {
		next, err := skipName(pkt, off)
		if err != nil {
			return nil, 0, rcode, err
		}
		if next+10 > len(pkt) {
			return nil, 0, rcode, errTruncatedMsg
		}

		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rrClass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))

		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			return nil, 0, rcode, errTruncatedMsg
		}

		if rrClass == ClassIN {
			switch rrType {
			case TypeA:
				if rdLen != 4 {
					return nil, 0, rcode, fmt.Errorf("dns: invalid A rdata len %d", rdLen)
				}
				ip := netip.AddrFrom4([4]byte(pkt[rdataStart:rdataEnd]))
				addrs = append(addrs, ip)
				if !hasTTL || ttl < minTTL {
					minTTL = ttl
					hasTTL = true
				}
			case TypeAAAA:
				if rdLen != 16 {
					return nil, 0, rcode, fmt.Errorf("dns: invalid AAAA rdata len %d", rdLen)
				}
				ip := netip.AddrFrom16([16]byte(pkt[rdataStart:rdataEnd])).Unmap()
				addrs = append(addrs, ip)
				if !hasTTL || ttl < minTTL {
					minTTL = ttl
					hasTTL = true
				}
			}
		}

		off = rdataEnd
	}

	return addrs, minTTL, rcode, nil
}

// skipName advances past a DNS wire name (handling label sequences and 0xC0 compression pointers)
// with strict bounds and cycle protection.
func skipName(pkt []byte, off int) (int, error) {
	const maxJumps = 16
	jumps := 0
	for {
		if off >= len(pkt) {
			return 0, errTruncatedMsg
		}
		length := pkt[off]
		if length == 0 {
			return off + 1, nil
		}
		switch length & 0xC0 {
		case 0xC0:
			// Compression pointer terminates the name at the current position (2 bytes).
			if off+1 >= len(pkt) {
				return 0, errTruncatedMsg
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return 0, errInvalidName
			}
			jumps++
			if jumps > maxJumps {
				return 0, errInvalidName
			}
			// A compression pointer ends the inline name in this record;
			// still validate the target chain won't loop on malformed input.
			if err := validatePointerChain(pkt, ptr, maxJumps-jumps); err != nil {
				return 0, err
			}
			return off + 2, nil
		case 0x00:
			off += 1 + int(length)
			if off > len(pkt) {
				return 0, errTruncatedMsg
			}
		default:
			return 0, errInvalidName
		}
	}
}

func validatePointerChain(pkt []byte, off int, budget int) error {
	for steps := 0; steps <= budget; steps++ {
		if off >= len(pkt) {
			return errTruncatedMsg
		}
		length := pkt[off]
		if length == 0 {
			return nil
		}
		switch length & 0xC0 {
		case 0xC0:
			if off+1 >= len(pkt) {
				return errTruncatedMsg
			}
			off = int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
		case 0x00:
			off += 1 + int(length)
		default:
			return errInvalidName
		}
	}
	return errInvalidName
}

package proxy

import (
	"bytes"
	"fmt"
	"net"
	"time"
)

// SplitKind defines a pure user-space ClientHello desynchronization method.
type SplitKind int

const (
	SplitDirect SplitKind = iota
	SplitTLSRecSNIMid
	SplitTCPSNIMid
	SplitTCPFirstByte
	SplitTCPMulti
	SplitTLSRec1AndSNI
	SplitTLSRecPos1TCPSplit
	SplitTLSRecMultiSmall
	SplitTLSRecSNIChop
	SplitTLSRecSNIPlus1
)

// StrategySpec describes a ClientHello splitting strategy applied to Discord connections.
type StrategySpec struct {
	Name        string
	Kind        SplitKind
	SeparateTCP bool
	InterDelay  time.Duration
	TCPSplitPos int
}

// WriteClientHello transmits a complete TLS ClientHello record over conn according to spec.
// If SNI parsing fails or no SNI is present, it falls back cleanly to a direct write.
func WriteClientHello(conn net.Conn, record []byte, spec StrategySpec) error {
	if tc, ok := unwrapTCPConn(conn); ok {
		_ = tc.SetNoDelay(true)
	} else if nd, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = nd.SetNoDelay(true)
	}

	chunks := buildChunks(record, spec)
	for i, chunk := range chunks {
		if i > 0 && spec.InterDelay > 0 {
			time.Sleep(spec.InterDelay)
		}
		if err := writeAll(conn, chunk); err != nil {
			return fmt.Errorf("proxy: write client hello chunk %d: %w", i, err)
		}
	}
	return nil
}

func buildChunks(record []byte, spec StrategySpec) [][]byte {
	sniStart, sniEnd, _, hasSNI := FindSNIOffset(record)
	sniMid := 0
	if hasSNI {
		sniMid = sniStart + (sniEnd-sniStart)/2
		if sniMid <= TLSHeaderLen {
			hasSNI = false
		}
	}

	chunks := buildBaseChunks(record, spec, sniStart, sniEnd, sniMid, hasSNI)
	if spec.TCPSplitPos > 0 {
		var payload []byte
		if len(chunks) == 1 {
			payload = chunks[0]
		} else {
			payload = bytes.Join(chunks, nil)
		}
		if spec.TCPSplitPos < len(payload) {
			return [][]byte{payload[:spec.TCPSplitPos], payload[spec.TCPSplitPos:]}
		}
		return [][]byte{payload}
	}
	return chunks
}

func buildBaseChunks(record []byte, spec StrategySpec, sniStart, sniEnd, sniMid int, hasSNI bool) [][]byte {
	switch spec.Kind {
	case SplitTLSRecSNIPlus1:
		var splitOff int
		switch {
		case hasSNI && sniStart+1 > TLSHeaderLen && sniStart+1 < sniEnd:
			splitOff = (sniStart + 1) - TLSHeaderLen
		case hasSNI:
			splitOff = sniMid - TLSHeaderLen
		default:
			splitOff = 1
		}
		recs, err := SplitTLSRecords(record, splitOff)
		if err != nil {
			return [][]byte{record}
		}
		if !spec.SeparateTCP {
			return [][]byte{bytes.Join(recs, nil)}
		}
		return recs

	case SplitTLSRecSNIMid:
		if !hasSNI {
			return [][]byte{record}
		}
		recs, err := SplitTLSRecords(record, sniMid-TLSHeaderLen)
		if err != nil {
			return [][]byte{record}
		}
		if !spec.SeparateTCP {
			return [][]byte{bytes.Join(recs, nil)}
		}
		return recs

	case SplitTLSRec1AndSNI:
		var recs [][]byte
		var err error
		if !hasSNI {
			recs, err = SplitTLSRecords(record, 1)
		} else {
			recs, err = SplitTLSRecords(record, 1, sniMid-TLSHeaderLen)
		}
		if err != nil {
			return [][]byte{record}
		}
		if !spec.SeparateTCP {
			return [][]byte{bytes.Join(recs, nil)}
		}
		return recs

	case SplitTLSRecPos1TCPSplit:
		recs, err := SplitTLSRecords(record, 1)
		if err != nil {
			return [][]byte{record}
		}
		combined := bytes.Join(recs, nil)
		if len(combined) <= TLSHeaderLen {
			return [][]byte{combined}
		}
		return [][]byte{combined[:TLSHeaderLen], combined[TLSHeaderLen:]}

	case SplitTLSRecMultiSmall:
		if !hasSNI || sniStart <= TLSHeaderLen || sniEnd <= sniMid {
			recs, err := SplitTLSRecords(record, 1)
			if err != nil {
				return [][]byte{record}
			}
			return recs
		}
		recs, err := SplitTLSRecords(
			record,
			sniStart-TLSHeaderLen,
			sniMid-TLSHeaderLen,
			sniEnd-TLSHeaderLen,
		)
		if err != nil {
			return [][]byte{record}
		}
		if !spec.SeparateTCP {
			return [][]byte{bytes.Join(recs, nil)}
		}
		return recs

	case SplitTLSRecSNIChop:
		var recs [][]byte
		var err error
		if hasSNI && sniStart > TLSHeaderLen && sniEnd > sniStart {
			sniStartPayload := sniStart - TLSHeaderLen
			sniEndPayload := sniEnd - TLSHeaderLen
			offsets := make([]int, 0, 2+(sniEndPayload-sniStartPayload)/2)
			if 1 < sniStartPayload {
				offsets = append(offsets, 1)
			}
			offsets = append(offsets, sniStartPayload)
			for pos := sniStartPayload; sniEndPayload-pos > 4; {
				if sniEndPayload-pos == 5 {
					pos += 2
				} else {
					pos += 3
				}
				offsets = append(offsets, pos)
			}
			offsets = append(offsets, sniEndPayload)
			recs, err = SplitTLSRecords(record, offsets...)
		} else {
			recs, err = SplitTLSRecords(record, 1, 4, 7, 10)
		}
		if err != nil {
			return [][]byte{record}
		}
		if !spec.SeparateTCP {
			return [][]byte{bytes.Join(recs, nil)}
		}
		return recs

	case SplitTCPSNIMid:
		if !hasSNI || sniMid <= 0 || sniMid >= len(record) {
			return [][]byte{record}
		}
		return [][]byte{record[:sniMid], record[sniMid:]}

	case SplitTCPFirstByte:
		if len(record) < 2 {
			return [][]byte{record}
		}
		return [][]byte{record[:1], record[1:]}

	case SplitTCPMulti:
		if !hasSNI || sniMid <= 2 || sniMid >= len(record) {
			if len(record) < 2 {
				return [][]byte{record}
			}
			return [][]byte{record[:1], record[1:]}
		}
		return [][]byte{record[:2], record[2:sniMid], record[sniMid:]}

	case SplitDirect:
		fallthrough
	default:
		return [][]byte{record}
	}
}

func writeAll(w net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return net.ErrClosed
		}
	}
	return nil
}

func unwrapTCPConn(c net.Conn) (*net.TCPConn, bool) {
	if bc, ok := c.(*BufferedConn); ok {
		c = bc.Unwrap()
	}
	tc, ok := c.(*net.TCPConn)
	return tc, ok
}

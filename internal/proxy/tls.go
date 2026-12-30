package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	TLSHeaderLen            = 5
	TLSMaxRecordLen         = 16384
	TLSRecordHandshake      = 0x16
	TLSHandshakeClientHello = 0x01
)

// BufferedConn wraps a net.Conn with a bufio.Reader so bytes peeked or buffered
// during HTTP CONNECT parsing are never lost before TLS/TCP tunneling.
type BufferedConn struct {
	net.Conn
	r *bufio.Reader
}

// NewBufferedConn creates a BufferedConn backed by conn.
func NewBufferedConn(conn net.Conn) *BufferedConn {
	return &BufferedConn{
		Conn: conn,
		r:    bufio.NewReaderSize(conn, 4096),
	}
}

// Reader returns the underlying bufio.Reader.
func (c *BufferedConn) Reader() *bufio.Reader {
	return c.r
}

// Read reads from the buffered stream first, then directly from Conn.
func (c *BufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// DrainBuffered reads any bytes currently buffered in memory without blocking on Conn.
func (c *BufferedConn) DrainBuffered() ([]byte, error) {
	n := c.r.Buffered()
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(c.r, buf)
	return buf, err
}

// Unwrap returns the underlying net.Conn.
func (c *BufferedConn) Unwrap() net.Conn {
	return c.Conn
}

// CloseWrite half-closes the write side when the underlying connection supports it.
func (c *BufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ReadInitialRecord reads the initial packet from r.
// If the stream begins with a TLS Handshake record (0x16 0x03 ...), it reads the
// entire record payload using io.ReadFull so large Post-Quantum ClientHello messages
// (~1600-2000+ bytes) are captured completely. Non-TLS or incomplete records are
// returned with isClientHello=false so callers can pass them through untouched.
func ReadInitialRecord(r io.Reader) (raw []byte, isClientHello bool, err error) {
	var hdr [TLSHeaderLen]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if n > 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return bytes.Clone(hdr[:n]), false, nil
		}
		return nil, false, err
	}

	if hdr[0] != TLSRecordHandshake || hdr[1] != 0x03 {
		return bytes.Clone(hdr[:]), false, nil
	}

	payloadLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if payloadLen == 0 || payloadLen > TLSMaxRecordLen {
		return bytes.Clone(hdr[:]), false, nil
	}

	raw = make([]byte, TLSHeaderLen+payloadLen)
	copy(raw[:TLSHeaderLen], hdr[:])

	pn, err := io.ReadFull(r, raw[TLSHeaderLen:])
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return raw[:TLSHeaderLen+pn], false, nil
		}
		return nil, false, err
	}

	if raw[TLSHeaderLen] != TLSHandshakeClientHello {
		return raw, false, nil
	}
	return raw, true, nil
}

// FindSNIOffset parses a complete TLS Handshake ClientHello record and returns
// the byte indices [start:end] of the SNI hostname inside record.
func FindSNIOffset(record []byte) (start, end int, sni string, ok bool) {
	// Minimum: 5B TLS record header + 4B handshake header + 2B version + 32B random + 1B sessionID len
	if len(record) < TLSHeaderLen+4+2+32+1 {
		return 0, 0, "", false
	}
	if record[0] != TLSRecordHandshake || record[TLSHeaderLen] != TLSHandshakeClientHello {
		return 0, 0, "", false
	}

	curr := TLSHeaderLen + 4 // skip handshake type (1B) + uint24 length (3B)
	curr += 2 + 32           // skip legacy_version (2B) + random (32B)
	if curr >= len(record) {
		return 0, 0, "", false
	}

	// Session ID
	sidLen := int(record[curr])
	curr += 1 + sidLen
	if curr+2 > len(record) {
		return 0, 0, "", false
	}

	// Cipher Suites
	cipherLen := int(binary.BigEndian.Uint16(record[curr : curr+2]))
	curr += 2 + cipherLen
	if curr+1 > len(record) {
		return 0, 0, "", false
	}

	// Compression Methods
	compLen := int(record[curr])
	curr += 1 + compLen
	if curr+2 > len(record) {
		return 0, 0, "", false
	}

	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(record[curr : curr+2]))
	curr += 2
	extEnd := curr + extTotalLen
	if extEnd > len(record) {
		return 0, 0, "", false
	}

	for curr+4 <= extEnd {
		extType := binary.BigEndian.Uint16(record[curr : curr+2])
		extLen := int(binary.BigEndian.Uint16(record[curr+2 : curr+4]))
		curr += 4
		if curr+extLen > extEnd {
			return 0, 0, "", false
		}

		// server_name extension (0x0000): ListLen(2) + NameType(1) + NameLen(2) + Hostname
		if extType == 0x0000 {
			if extLen < 5 {
				return 0, 0, "", false
			}
			nameType := record[curr+2]
			nameLen := int(binary.BigEndian.Uint16(record[curr+3 : curr+5]))
			start = curr + 5
			end = start + nameLen
			if nameType != 0x00 || nameLen == 0 || end > curr+extLen {
				return 0, 0, "", false
			}
			return start, end, string(record[start:end]), true
		}

		curr += extLen
	}

	return 0, 0, "", false
}

// SplitTLSRecords splits a single TLS Handshake record into multiple valid TLS records
// at the given strictly-increasing payload byte offsets.
func SplitTLSRecords(record []byte, payloadOffsets ...int) ([][]byte, error) {
	if len(record) <= TLSHeaderLen {
		return nil, errors.New("proxy: tls record too short")
	}
	if record[0] != TLSRecordHandshake {
		return nil, errors.New("proxy: not a tls handshake record")
	}
	declaredLen := int(binary.BigEndian.Uint16(record[3:5]))
	payload := record[TLSHeaderLen:]
	if declaredLen != len(payload) {
		return nil, fmt.Errorf("proxy: tls record length mismatch: header=%d actual=%d", declaredLen, len(payload))
	}

	var cuts []int
	prev := 0
	for _, off := range payloadOffsets {
		if off > prev && off < len(payload) {
			cuts = append(cuts, off)
			prev = off
		}
	}
	if len(cuts) == 0 {
		return [][]byte{bytes.Clone(record)}, nil
	}
	cuts = append(cuts, len(payload))

	records := make([][]byte, 0, len(cuts))
	start := 0
	for _, end := range cuts {
		chunk := payload[start:end]
		rec := make([]byte, TLSHeaderLen+len(chunk))
		rec[0] = record[0]
		rec[1] = record[1]
		rec[2] = record[2]
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))
		copy(rec[TLSHeaderLen:], chunk)
		records = append(records, rec)
		start = end
	}

	return records, nil
}

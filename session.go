package minissl

import (
	"bytes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
)

type session struct {
	net.Conn
	version              []byte
	cipher, clientCipher cipher.Stream
	mac                  MAC
	seq                  uint64
	plaintext            bytes.Buffer
}

func (s *session) Read(b []byte) (n int, err error) {
	if s.plaintext.Len() != 0 {
		return s.plaintext.Read(b)
	}

	r, err := readRecord(s.Conn)
	if err != nil {
		return 0, err
	}
	if r.Length < 1+md5.Size || 5+r.Length > 0x4000 {
		return 0, errors.New("invalid record length")
	}

	// decrypt record
	s.clientCipher.XORKeyStream(r.Fragment, r.Fragment)

	// if alert
	if r.ContentType == 0x15 {
		if r.Fragment[0] == 0x01 && r.Fragment[1] == 0x00 { // connection closed
			s.Close()
			return 0, io.EOF
		}

		return 0, errors.New("unhandled alert received")
	}

	// throw away the client MAC
	plaintext := r.Fragment[:r.Length-md5.Size]

	// copy to b, buffer the rest
	n = copy(b, plaintext)
	if n < len(plaintext) {
		s.plaintext.Write(plaintext[n:])
	}

	return n, nil
}

func (s *session) Write(b []byte) (n int, err error) {
	var written int
	for chunk := range slices.Chunk(b, 0x4000-5-md5.Size) {
		record := append([]byte{0x17}, s.version...)
		record = binary.BigEndian.AppendUint16(record, uint16(len(chunk)))

		_, err := s.Conn.Write(s.encrypt(chunk, record))
		if err != nil {
			return written, err
		}

		written += len(chunk)
	}

	return written, nil
}

func (s *session) encrypt(payload []byte, record []byte) []byte {
	// append MAC
	payload = append(payload, s.mac.MAC(nil, binary.BigEndian.AppendUint64(nil, s.seq), record, payload, nil)...)
	s.seq++

	// update length
	binary.BigEndian.PutUint16(record[3:], uint16(len(payload)))

	// encrypt
	s.cipher.XORKeyStream(payload, payload)
	record = append(record, payload...)

	return record
}

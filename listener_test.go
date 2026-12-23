package minissl_test

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/patapancakes/minissl"
	"golang.org/x/sync/errgroup"
)

const DataLen = 1024 * 1024 * 4 // 4MB

type OpenSSLReader struct {
	io.Reader
}

func (or OpenSSLReader) Read(b []byte) (int, error) {
	buf := make([]byte, len(b))
	or.Reader.Read(buf)

	// interactive command characters
	for _, ch := range []byte{'B', 'Q', 'R'} {
		buf = bytes.ReplaceAll(buf, []byte{ch}, nil)
	}

	return copy(b, buf), nil
}

func TestSSLCompatibility(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		cipher   string
	}{
		{"SSL3_RC4_MD5", "-ssl3", "RC4-MD5"},
		{"SSL3_EXP_RC4_MD5", "-ssl3", "EXP-RC4-MD5"},
		{"TLS1_RC4_MD5", "-tls1", "RC4-MD5"},
		{"TLS1_EXP_RC4_MD5", "-tls1", "EXP-RC4-MD5"},
		{"SSL2H_SSL3_RC4_MD5", "-no_tls1 -no_tls1_1 -no_tls1_2", "RC4-MD5"},
		{"SSL2H_SSL3_EXP_RC4_MD5", "-no_tls1 -no_tls1_1 -no_tls1_2", "EXP-RC4-MD5"},
		{"SSL2H_TLS1_RC4_MD5", "-no_ssl3 -no_tls1_1 -no_tls1_2", "RC4-MD5"},
		{"SSL2H_TLS1_EXP_RC4_MD5", "-no_ssl3 -no_tls1_1 -no_tls1_2", "EXP-RC4-MD5"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			l, err := minissl.NewListener("127.0.0.1:8443", "www.example.com", false)
			if err != nil {
				t.Fatal(err)
			}

			defer l.Close()

			cmd := exec.CommandContext(t.Context(), "./testdata/bin/openssl", strings.Split(fmt.Sprintf("s_client -connect 127.0.0.1:8443 %s -cipher %s", test.protocol, test.cipher), " ")...)
			cmd.Stderr = os.Stderr

			sslWriter, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}

			sslReader, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}

			srcHash := md5.New()
			dstHash := md5.New()

			var eg errgroup.Group
			eg.Go(func() error { // server
				c, err := l.Accept()
				if err != nil {
					return fmt.Errorf("server errored: %w", err)
				}

				_, err = io.Copy(c, c)
				if err != nil && !errors.Is(err, syscall.EPIPE) {
					return fmt.Errorf("server errored: %w", err)
				}

				return nil
			})
			eg.Go(func() error { // client
				err := cmd.Run()
				if err != nil {
					return fmt.Errorf("client errored: %w", err)
				}

				return nil
			})
			eg.Go(func() error { // data writer
				defer sslWriter.Close()

				_, err = io.Copy(io.MultiWriter(srcHash, sslWriter), io.LimitReader(OpenSSLReader{rand.Reader}, DataLen))
				if err != nil && err != io.EOF {
					return fmt.Errorf("writer errored: %w", err)
				}

				return nil
			})
			eg.Go(func() error { // data reader
				defer sslReader.Close()

				_, err = io.Copy(dstHash, io.LimitReader(sslReader, DataLen))
				if err != nil && err != io.EOF {
					return fmt.Errorf("reader errored: %w", err)
				}

				return nil
			})
			err = eg.Wait()
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(srcHash.Sum(nil), srcHash.Sum(nil)) {
				t.Fatal("hash mismatch")
			}
		})
	}
}

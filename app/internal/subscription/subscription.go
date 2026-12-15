// Package subscription implements Pereprava's single-profile PP1 format.
package subscription

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"vless-bridge/internal/client"
)

const maxSize = 8192 + 8 + 12 + 16

var ErrInvalid = errors.New("подписка недоступна, повреждена или устарела")
var encoding = base64.RawURLEncoding.Strict()

type Profile struct {
	Source   string
	Link     string
	Revision int64
}

func New(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(base, "?#") {
		return "", ErrInvalid
	}
	id, key := make([]byte, 24), make([]byte, 32)
	rand.Read(id)
	rand.Read(key)
	source := strings.TrimRight(base, "/") + "/" + encoding.EncodeToString(id) + ".pp#pp1=" + encoding.EncodeToString(key)
	_, _, err = parse(source)
	return source, err
}

func parse(source string) (string, cipher.AEAD, error) {
	endpoint, k, ok := strings.Cut(source, "#pp1=")
	u, err := url.Parse(endpoint)
	if !ok || len(source) > 2048 || len(k) != 43 || err != nil || !strings.HasPrefix(endpoint, "https://") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(endpoint, "?#") {
		return "", nil, ErrInvalid
	}
	key, err := encoding.DecodeString(k)
	if err != nil || len(key) != 32 {
		return "", nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", nil, ErrInvalid
	}
	gcm, err := cipher.NewGCM(block)
	return endpoint, gcm, err
}

func valid(link string) bool {
	_, err := client.ParseLink(link)
	return err == nil && utf8.ValidString(link) && len(link) <= 8192 && !strings.ContainsAny(link, "\r\n\x00")
}

func (p Profile) Seal() ([]byte, error) {
	_, gcm, err := parse(p.Source)
	if err != nil || !valid(p.Link) || p.Revision <= 0 {
		return nil, ErrInvalid
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	data := binary.BigEndian.AppendUint64(nil, uint64(p.Revision))
	return gcm.Seal(nonce, nonce, append(data, p.Link...), []byte("PP1")), nil
}

func (p Profile) Open(data []byte) (Profile, error) {
	_, gcm, err := parse(p.Source)
	if err != nil || len(data) > maxSize || len(data) <= 36 {
		return p, ErrInvalid
	}
	plain, err := gcm.Open(nil, data[:12], data[12:], []byte("PP1"))
	if err != nil {
		return p, ErrInvalid
	}
	rev := int64(binary.BigEndian.Uint64(plain))
	link := string(plain[8:])
	if rev <= 0 || rev < p.Revision || (rev == p.Revision && p.Link != link) || !valid(link) {
		return p, ErrInvalid
	}
	return Profile{p.Source, link, rev}, nil
}

func (p Profile) Fetch() (Profile, error) {
	return p.fetch(http.DefaultTransport)
}

func (p Profile) fetch(transport http.RoundTripper) (Profile, error) {
	endpoint, _, err := parse(p.Source)
	if err != nil {
		return p, ErrInvalid
	}
	c := http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("GET", endpoint, nil)
	if err != nil {
		return p, ErrInvalid
	}
	req.Header.Set("Cache-Control", "no-cache")
	res, err := c.Do(req)
	if err != nil {
		return p, ErrInvalid
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return p, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil {
		return p, ErrInvalid
	}
	return p.Open(data)
}

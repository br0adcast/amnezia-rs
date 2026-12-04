// Command golden generates deterministic WireGuard/AmneziaWG byte-level
// golden vectors from the Go reference implementation
// (github.com/amnezia-vpn/amneziawg-go/v3).
//
// It brings up two in-memory devices (A and B) wired together with fake
// conn.Bind / tun.Device implementations, drives a real Noise IKpsk2 handshake
// through them, and records the exact wire bytes plus every random field
// (ephemeral keys, indices, timestamp, cookie) so the Rust port can recompute
// the crypto instead of comparing random bytes blindly.
//
// Usage:
//
//	cd tools/golden && go run . -out ../../tests/golden/vectors
package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// Fixed, committed test-only key material. These are WireGuard's public RFC
// 7748 test keys and must never be used outside tests.
const (
	privateKeyAHex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	privateKeyBHex = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	presharedHex   = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
)

// Boundary of a TAI64N timestamp, re-exported for readability.
const timestampSize = 12

const (
	endpointA = "10.0.0.1:10001"
	endpointB = "10.0.0.2:10002"
)

// ---------------------------------------------------------------------------
// Fake endpoint
// ---------------------------------------------------------------------------

type fakeEndpoint string

func (e fakeEndpoint) ClearSrc()           {}
func (e fakeEndpoint) SrcToString() string { return "" }
func (e fakeEndpoint) DstToString() string { return string(e) }
func (e fakeEndpoint) DstToBytes() []byte  { return []byte(e) }
func (e fakeEndpoint) DstIP() netip.Addr   { return netip.AddrFrom4([4]byte{10, 0, 0, 1}) }
func (e fakeEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

var _ conn.Endpoint = fakeEndpoint("")

// ---------------------------------------------------------------------------
// Fake conn.Bind: records every Send, delivers only when told to.
// ---------------------------------------------------------------------------

type rxPacket struct {
	data []byte
	src  conn.Endpoint
}

type fakeBind struct {
	name string
	self fakeEndpoint

	mu     sync.Mutex
	sent   [][]byte
	rx     chan rxPacket
	closed chan struct{}
}

func newFakeBind(name, self string) *fakeBind {
	return &fakeBind{
		name:   name,
		self:   fakeEndpoint(self),
		rx:     make(chan rxPacket, 64),
		closed: make(chan struct{}),
	}
}

func (b *fakeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	// Device.BindUpdate always Close()s before Open()ing; give the new receive
	// routine a fresh close signal so the bind can be reopened.
	b.mu.Lock()
	select {
	case <-b.closed:
		b.closed = make(chan struct{})
	default:
	}
	closed := b.closed
	b.mu.Unlock()

	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, os.ErrClosed
		case pkt := <-b.rx:
			n := copy(bufs[0], pkt.data)
			sizes[0] = n
			eps[0] = pkt.src
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, 51820, nil
}

func (b *fakeBind) Close() error {
	b.mu.Lock()
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	b.mu.Unlock()
	return nil
}

func (b *fakeBind) SetMark(mark uint32) error { return nil }

func (b *fakeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, buf := range bufs {
		b.sent = append(b.sent, append([]byte(nil), buf...))
	}
	return nil
}

func (b *fakeBind) ParseEndpoint(s string) (conn.Endpoint, error) { return fakeEndpoint(s), nil }

func (b *fakeBind) BatchSize() int { return 1 }

// inject delivers a packet into this bind's receive path as if it came from src.
func (b *fakeBind) inject(data []byte, src conn.Endpoint) error {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	select {
	case <-closed:
		return os.ErrClosed
	case b.rx <- rxPacket{data: append([]byte(nil), data...), src: src}:
		return nil
	}
}

// waitForType polls the recorded sends for the first packet whose little-endian
// type field equals typ and returns a copy of it.
func (b *fakeBind) waitForType(typ uint32, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	seen := 0
	for time.Now().Before(deadline) {
		b.mu.Lock()
		for seen < len(b.sent) {
			pkt := b.sent[seen]
			seen++
			if len(pkt) >= 4 && binary.LittleEndian.Uint32(pkt[:4]) == typ {
				out := append([]byte(nil), pkt...)
				b.mu.Unlock()
				return out, nil
			}
		}
		b.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
	return nil, fmt.Errorf("timeout waiting for message type %d on %s", typ, b.name)
}

// ---------------------------------------------------------------------------
// Fake tun.Device
// ---------------------------------------------------------------------------

type fakeTun struct {
	name    string
	events  chan tun.Event
	closed  chan struct{}
	closeOn sync.Once
}

func newFakeTun(name string) *fakeTun {
	t := &fakeTun{name: name, events: make(chan tun.Event, 1), closed: make(chan struct{})}
	t.events <- tun.EventUp
	return t
}

func (t *fakeTun) File() *os.File { return nil }

func (t *fakeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}

func (t *fakeTun) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }

func (t *fakeTun) MTU() (int, error) { return 1420, nil }

func (t *fakeTun) Name() (string, error) { return t.name, nil }

func (t *fakeTun) Events() <-chan tun.Event { return t.events }

func (t *fakeTun) Close() error {
	t.closeOn.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *fakeTun) BatchSize() int { return 1 }

// ---------------------------------------------------------------------------
// Unsafe access to the reference's unexported state (generator-only).
// ---------------------------------------------------------------------------

func fieldAddr(v any, names ...string) unsafe.Pointer {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Ptr {
		panic("fieldAddr requires a pointer")
	}
	rv = rv.Elem()
	for _, name := range names {
		rv = rv.FieldByName(name)
		if !rv.IsValid() {
			panic("fieldAddr: no such field: " + name)
		}
	}
	return unsafe.Pointer(rv.UnsafeAddr())
}

func peerHandshake(p *device.Peer) *device.Handshake {
	return (*device.Handshake)(fieldAddr(p, "handshake"))
}

func peerCookieGenerator(p *device.Peer) *device.CookieGenerator {
	return (*device.CookieGenerator)(fieldAddr(p, "cookieGenerator"))
}

func peerKeypairs(p *device.Peer) *device.Keypairs {
	return (*device.Keypairs)(fieldAddr(p, "keypairs"))
}

func deviceCookieChecker(d *device.Device) *device.CookieChecker {
	return (*device.CookieChecker)(fieldAddr(d, "cookieChecker"))
}

func handshakeEphemeralPrivate(h *device.Handshake) []byte {
	return (*[32]byte)(fieldAddr(h, "localEphemeral"))[:]
}

func keypairSendKey(kp *device.Keypair) []byte {
	iface := (*[2]unsafe.Pointer)(fieldAddr(kp, "send"))
	return (*[32]byte)(iface[1])[:]
}

func keypairRemoteIndex(kp *device.Keypair) uint32 {
	return *(*uint32)(fieldAddr(kp, "remoteIndex"))
}

// ---------------------------------------------------------------------------
// Key helpers + minimal Noise transcript recompute for recording plaintexts.
// ---------------------------------------------------------------------------

func parsePrivateKey(hexStr string) device.NoisePrivateKey {
	var sk device.NoisePrivateKey
	if err := sk.FromHex(hexStr); err != nil {
		panic(err)
	}
	return sk
}

func publicOf(sk device.NoisePrivateKey) device.NoisePublicKey {
	var pk device.NoisePublicKey
	curve25519.ScalarBaseMult((*[32]byte)(&pk), (*[32]byte)(&sk))
	return pk
}

func pABytes() []byte { pk := publicOf(parsePrivateKey(privateKeyAHex)); return pk[:] }
func pBBytes() []byte { pk := publicOf(parsePrivateKey(privateKeyBHex)); return pk[:] }
func pBPriv() []byte  { sk := parsePrivateKey(privateKeyBHex); return sk[:] }

func blake2s256Sum(data []byte) [32]byte {
	return blake2s.Sum256(data)
}

func blake2s256Concat(a, b []byte) [32]byte {
	h, _ := blake2s.New256(nil)
	h.Write(a)
	h.Write(b)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacNew(key []byte) hash.Hash {
	return hmac.New(func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}, key)
}

func hmacBlake2s(key, data []byte) [32]byte {
	mac := hmacNew(key)
	mac.Write(data)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func mixHash32(h [32]byte, data []byte) [32]byte {
	hsh, _ := blake2s.New256(nil)
	hsh.Write(h[:])
	hsh.Write(data)
	var out [32]byte
	copy(out[:], hsh.Sum(nil))
	return out
}

func kdf1(key, input []byte) [32]byte {
	prk := hmacBlake2s(key, input)
	return hmacBlake2s(prk[:], []byte{0x1})
}

func kdf2(key, input []byte) (t0, t1 [32]byte) {
	prk := hmacBlake2s(key, input)
	t0 = hmacBlake2s(prk[:], []byte{0x1})
	tail := append(append([]byte(nil), t0[:]...), 0x2)
	t1 = hmacBlake2s(prk[:], tail)
	return
}

func dh(priv, pub []byte) []byte {
	var out, s, p [32]byte
	copy(s[:], priv)
	copy(p[:], pub)
	curve25519.ScalarMult(&out, &s, &p)
	return out[:]
}

// decryptInitiationTimestamp re-derives the timestamp AEAD key exactly as the
// responder does, so the generator can record the plaintext timestamp.
func decryptInitiationTimestamp(aPub, aEph, staticField, timestampField []byte) ([]byte, error) {
	initialChain := blake2s256Sum([]byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
	initialHash := mixHash32(initialChain, []byte("WireGuard v1 zx2c4 Jason@zx2c4.com"))

	hash := mixHash32(initialHash, pBBytes())
	hash = mixHash32(hash, aEph)
	ck := kdf1(initialChain[:], aEph)

	ss := dh(pBPriv(), aEph)
	ck, key := kdf2(ck[:], ss)
	aead, _ := chacha20poly1305.New(key[:])
	if _, err := aead.Open(nil, make([]byte, 12), staticField, hash[:]); err != nil {
		return nil, fmt.Errorf("static decrypt: %w", err)
	}
	hash = mixHash32(hash, staticField)

	ss2 := dh(pBPriv(), aPub)
	_, key = kdf2(ck[:], ss2)
	aead, _ = chacha20poly1305.New(key[:])
	ts, err := aead.Open(nil, make([]byte, 12), timestampField, hash[:])
	if err != nil {
		return nil, fmt.Errorf("timestamp decrypt: %w", err)
	}
	if len(ts) != timestampSize {
		return nil, fmt.Errorf("unexpected timestamp length %d", len(ts))
	}
	return ts, nil
}

// ---------------------------------------------------------------------------
// Vector schema
// ---------------------------------------------------------------------------

type vector struct {
	Kind string `json:"kind"`
	File string `json:"file"`

	InitiatorStaticPrivate string `json:"initiator_static_private"`
	InitiatorStaticPublic  string `json:"initiator_static_public"`
	ResponderStaticPrivate string `json:"responder_static_private"`
	ResponderStaticPublic  string `json:"responder_static_public"`
	PresharedKey           string `json:"preshared_key"`

	Type     *uint32 `json:"type,omitempty"`
	Sender   *uint32 `json:"sender,omitempty"`
	Receiver *uint32 `json:"receiver,omitempty"`

	EphemeralPublic  string `json:"ephemeral_public,omitempty"`
	EphemeralPrivate string `json:"ephemeral_private,omitempty"`
	StaticField      string `json:"static_field,omitempty"`
	TimestampField   string `json:"timestamp_field,omitempty"`
	Timestamp        string `json:"timestamp,omitempty"`
	EmptyField       string `json:"empty_field,omitempty"`

	InitiatorEphemeralPublic string `json:"initiator_ephemeral_public,omitempty"`
	ResponderEphemeralPublic string `json:"responder_ephemeral_public,omitempty"`

	Mac1            string `json:"mac1,omitempty"`
	Mac2            string `json:"mac2,omitempty"`
	RecipientPublic string `json:"recipient_public,omitempty"`

	Nonce     string `json:"nonce,omitempty"`
	Cookie    string `json:"cookie,omitempty"`
	CookieAad string `json:"cookie_aad,omitempty"`

	Counter   *uint64 `json:"counter,omitempty"`
	Key       string  `json:"key,omitempty"`
	Plaintext string  `json:"plaintext,omitempty"`
}

func hexb(b []byte) string    { return hex.EncodeToString(b) }
func u32ptr(v uint32) *uint32 { return &v }
func u64ptr(v uint64) *uint64 { return &v }

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	outDir := flag.String("out", "../../tests/golden/vectors", "output vectors directory")
	flag.Parse()

	if err := run(*outDir); err != nil {
		fmt.Fprintln(os.Stderr, "golden:", err)
		os.Exit(1)
	}
}

type pair struct {
	a, b       *device.Device
	bindA      *fakeBind
	bindB      *fakeBind
	tunA, tunB *fakeTun
	peerAtoB   *device.Peer
	peerBtoA   *device.Peer
}

func newPair() (*pair, error) {
	skA := parsePrivateKey(privateKeyAHex)
	skB := parsePrivateKey(privateKeyBHex)
	pubA := publicOf(skA)
	pubB := publicOf(skB)

	var psk device.NoisePresharedKey
	if err := psk.FromHex(presharedHex); err != nil {
		return nil, err
	}

	bindA := newFakeBind("A", endpointA)
	bindB := newFakeBind("B", endpointB)
	tunA := newFakeTun("tunA")
	tunB := newFakeTun("tunB")
	logger := device.NewLogger(device.LogLevelSilent, "")

	a := device.NewDevice(tunA, bindA, logger)
	b := device.NewDevice(tunB, bindB, logger)

	cfgA := uapiDevice(hexb(skA[:]), hexb(pubB[:]), hexb(psk[:]), "10.0.0.2/32", endpointB)
	cfgB := uapiDevice(hexb(skB[:]), hexb(pubA[:]), hexb(psk[:]), "10.0.0.1/32", endpointA)
	if err := a.IpcSet(cfgA); err != nil {
		return nil, fmt.Errorf("configure A: %w", err)
	}
	if err := b.IpcSet(cfgB); err != nil {
		return nil, fmt.Errorf("configure B: %w", err)
	}
	if err := a.Up(); err != nil {
		return nil, fmt.Errorf("A up: %w", err)
	}
	if err := b.Up(); err != nil {
		return nil, fmt.Errorf("B up: %w", err)
	}

	p := &pair{a: a, b: b, bindA: bindA, bindB: bindB, tunA: tunA, tunB: tunB}
	p.peerAtoB = a.LookupPeer(pubB)
	p.peerBtoA = b.LookupPeer(pubA)
	if p.peerAtoB == nil || p.peerBtoA == nil {
		return nil, errors.New("peers not configured")
	}
	return p, nil
}

func (p *pair) close() {
	p.a.Close()
	p.b.Close()
}

func uapiDevice(privHex, peerPubHex, pskHex, allowedIP, endpoint string) string {
	return fmt.Sprintf(
		"private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\npreshared_key=%s\nprotocol_version=1\nreplace_allowed_ips=true\nallowed_ip=%s\nendpoint=%s\n\n",
		privHex, peerPubHex, pskHex, allowedIP, endpoint)
}

func run(outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	p, err := newPair()
	if err != nil {
		return err
	}
	defer p.close()

	// 1. A creates and sends the handshake initiation.
	if err := p.peerAtoB.SendHandshakeInitiation(false); err != nil {
		return fmt.Errorf("send initiation: %w", err)
	}
	initPkt, err := p.bindA.waitForType(device.MessageInitiationType, 5*time.Second)
	if err != nil {
		return err
	}
	initMsg := new(device.MessageInitiation)
	if err := binary.Read(bytes.NewReader(initPkt), binary.LittleEndian, initMsg); err != nil {
		return fmt.Errorf("parse initiation: %w", err)
	}

	// Capture A's ephemeral private key while it is still live (A has not yet
	// consumed a response, so BeginSymmetricSession has not zeroed it).
	aEphPriv := append([]byte(nil), handshakeEphemeralPrivate(peerHandshake(p.peerAtoB))...)

	// 2. Deliver the initiation to B; B consumes and responds.
	if err := p.bindB.inject(initPkt, p.bindA.self); err != nil {
		return fmt.Errorf("inject initiation into B: %w", err)
	}
	respPkt, err := p.bindB.waitForType(device.MessageResponseType, 5*time.Second)
	if err != nil {
		return err
	}
	respMsg := new(device.MessageResponse)
	if err := binary.Read(bytes.NewReader(respPkt), binary.LittleEndian, respMsg); err != nil {
		return fmt.Errorf("parse response: %w", err)
	}

	// 3. Deliver the response to A; A consumes and derives the session.
	if err := p.bindA.inject(respPkt, p.bindB.self); err != nil {
		return fmt.Errorf("inject response into A: %w", err)
	}
	if err := waitKeypair(p.peerAtoB, 5*time.Second); err != nil {
		return err
	}

	tsPlain, err := decryptInitiationTimestamp(pABytes(), initMsg.Ephemeral[:], initMsg.Static[:], initMsg.Timestamp[:])
	if err != nil {
		return err
	}

	keypair := peerKeypairs(p.peerAtoB).Current()
	if keypair == nil {
		return errors.New("A has no current keypair")
	}
	sendKey := append([]byte(nil), keypairSendKey(keypair)...)
	receiverIndex := keypairRemoteIndex(keypair)

	common := func() vector {
		return vector{
			InitiatorStaticPrivate: privateKeyAHex,
			InitiatorStaticPublic:  hexb(pABytes()),
			ResponderStaticPrivate: privateKeyBHex,
			ResponderStaticPublic:  hexb(pBBytes()),
			PresharedKey:           presharedHex,
		}
	}

	// ---- initiation ----
	initVec := common()
	initVec.Kind = "initiation"
	initVec.File = "initiation.bin"
	initVec.Type = u32ptr(initMsg.Type)
	initVec.Sender = u32ptr(initMsg.Sender)
	initVec.EphemeralPublic = hexb(initMsg.Ephemeral[:])
	initVec.EphemeralPrivate = hexb(aEphPriv)
	initVec.StaticField = hexb(initMsg.Static[:])
	initVec.TimestampField = hexb(initMsg.Timestamp[:])
	initVec.Timestamp = hexb(tsPlain)
	initVec.Mac1 = hexb(initMsg.MAC1[:])
	initVec.Mac2 = hexb(initMsg.MAC2[:])
	initVec.RecipientPublic = hexb(pBBytes())
	if err := writeVector(outDir, initVec, initPkt); err != nil {
		return err
	}

	// ---- response ----
	respVec := common()
	respVec.Kind = "response"
	respVec.File = "response.bin"
	respVec.Type = u32ptr(respMsg.Type)
	respVec.Sender = u32ptr(respMsg.Sender)
	respVec.Receiver = u32ptr(respMsg.Receiver)
	respVec.EphemeralPublic = hexb(respMsg.Ephemeral[:])
	respVec.EmptyField = hexb(respMsg.Empty[:])
	respVec.Mac1 = hexb(respMsg.MAC1[:])
	respVec.Mac2 = hexb(respMsg.MAC2[:])
	respVec.RecipientPublic = hexb(pABytes())
	respVec.InitiatorEphemeralPublic = hexb(initMsg.Ephemeral[:])
	respVec.ResponderEphemeralPublic = hexb(respMsg.Ephemeral[:])
	respVec.Timestamp = hexb(tsPlain)
	if err := writeVector(outDir, respVec, respPkt); err != nil {
		return err
	}

	// ---- cookie reply (produced directly by the reference CookieChecker) ----
	checker := deviceCookieChecker(p.b)
	reply, err := checker.CreateReply(initPkt, initMsg.Sender, p.bindA.self.DstToBytes(), device.MessageCookieReplyType)
	if err != nil {
		return fmt.Errorf("create cookie reply: %w", err)
	}
	replyPkt := marshalLE(reply)
	encKey := blake2s256Concat([]byte("cookie--"), pBBytes())
	xa, _ := chacha20poly1305.NewX(encKey[:])
	cookie, err := xa.Open(nil, reply.Nonce[:], reply.Cookie[:], initMsg.MAC1[:])
	if err != nil {
		return fmt.Errorf("decrypt cookie reply: %w", err)
	}
	cookieVec := common()
	cookieVec.Kind = "cookie_reply"
	cookieVec.File = "cookie_reply.bin"
	cookieVec.Type = u32ptr(reply.Type)
	cookieVec.Receiver = u32ptr(reply.Receiver)
	cookieVec.Nonce = hexb(reply.Nonce[:])
	cookieVec.Cookie = hexb(cookie)
	cookieVec.CookieAad = hexb(initMsg.MAC1[:])
	cookieVec.RecipientPublic = hexb(pBBytes())
	if err := writeVector(outDir, cookieVec, replyPkt); err != nil {
		return err
	}

	// ---- initiation retry with MAC2 (via the reference CookieGenerator) ----
	gen := peerCookieGenerator(p.peerAtoB)
	if !gen.ConsumeReply(reply) {
		return errors.New("A failed to consume cookie reply")
	}
	retryPkt := append([]byte(nil), initPkt...)
	gen.AddMacs(retryPkt)
	retryMsg := new(device.MessageInitiation)
	if err := binary.Read(bytes.NewReader(retryPkt), binary.LittleEndian, retryMsg); err != nil {
		return fmt.Errorf("parse retry initiation: %w", err)
	}
	retryVec := common()
	retryVec.Kind = "initiation_retry"
	retryVec.File = "initiation_retry.bin"
	retryVec.Type = u32ptr(retryMsg.Type)
	retryVec.Sender = u32ptr(retryMsg.Sender)
	retryVec.EphemeralPublic = hexb(retryMsg.Ephemeral[:])
	retryVec.EphemeralPrivate = hexb(aEphPriv)
	retryVec.StaticField = hexb(retryMsg.Static[:])
	retryVec.TimestampField = hexb(retryMsg.Timestamp[:])
	retryVec.Timestamp = hexb(tsPlain)
	retryVec.Mac1 = hexb(retryMsg.MAC1[:])
	retryVec.Mac2 = hexb(retryMsg.MAC2[:])
	retryVec.RecipientPublic = hexb(pBBytes())
	retryVec.Cookie = hexb(cookie)
	if err := writeVector(outDir, retryVec, retryPkt); err != nil {
		return err
	}

	// ---- transport messages, sealed with A's reference send key ----
	payloads := [][]byte{
		nil,                              // 0 B keepalive
		{0x42},                           // 1 B
		bytes.Repeat([]byte{0x5a}, 1388), // 1388 B (largest of interest)
	}
	for i, pt := range payloads {
		pkt := sealTransport(sendKey, receiverIndex, uint64(i), pt)
		tv := common()
		tv.Kind = "transport"
		tv.File = fmt.Sprintf("transport_%d.bin", i)
		tv.Counter = u64ptr(uint64(i))
		tv.Receiver = u32ptr(receiverIndex)
		tv.Key = hexb(sendKey)
		tv.Plaintext = hexb(pt)
		tv.EphemeralPrivate = hexb(aEphPriv)
		tv.InitiatorEphemeralPublic = hexb(initMsg.Ephemeral[:])
		tv.ResponderEphemeralPublic = hexb(respMsg.Ephemeral[:])
		if err := writeVector(outDir, tv, pkt); err != nil {
			return err
		}
	}

	if err := writeObfVectors(outDir); err != nil {
		return err
	}

	if err := writeHeaderProtectionVectors(outDir); err != nil {
		return err
	}

	fmt.Printf("golden: wrote 7 wire vectors + obf.json + hdrprot.json to %s\n", outDir)
	return nil
}

func writeVector(outDir string, v vector, wire []byte) error {
	if err := os.WriteFile(filepath.Join(outDir, v.File), wire, 0o644); err != nil {
		return err
	}
	jsonBytes, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	jsonBytes = append(jsonBytes, '\n')
	name := v.File[:len(v.File)-len(".bin")] + ".json"
	return os.WriteFile(filepath.Join(outDir, name), jsonBytes, 0o644)
}

func waitKeypair(peer *device.Peer, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if peerKeypairs(peer).Current() != nil {
			return nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	return errors.New("timeout waiting for keypair")
}

func sealTransport(key []byte, receiver uint32, counter uint64, plaintext []byte) []byte {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	header := make([]byte, device.MessageTransportHeaderSize)
	binary.LittleEndian.PutUint32(header[0:4], device.MessageTransportType)
	binary.LittleEndian.PutUint32(header[4:8], receiver)
	binary.LittleEndian.PutUint64(header[8:16], counter)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return aead.Seal(header, nonce[:], plaintext, nil)
}

func marshalLE(v any) []byte {
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

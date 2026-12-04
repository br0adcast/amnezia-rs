// Deterministic AWG header-protection golden vectors (T2.4).
//
// The reference wires header protection through `device.HeaderProtectionCipher`
// (noise-protocol.go:647-655), which is a thin wrapper over
// `chacha20.NewUnauthenticatedCipher(key, salt)` (raw ChaCha20, counter 0,
// 12-byte nonce). The `key` field of that wrapper is unexported and only
// reachable after `IpcSet`, so this generator drives the exact same primitive
// directly: `golang.org/x/crypto/chacha20`. This is the authoritative call the
// reference makes; see the note recorded in the emitted JSON.
//
// Each entry records a `[S pad]` prefix followed by the bytes the reference HP
// actually XORs, plus the untouched trailing bytes:
//
//   - initiation / response / cookie: the whole packed message is XORed
//     (send.go:170,227,275), so `message` is the full 148/92/64-byte message and
//     `trailer` is the random trailer.
//   - transport: only the 16-byte transport header (Type/Receiver/Counter) is
//     XORed (`header := elem.buffer[padding : padding+MessageTransportHeaderSize]`,
//     send.go:594,640). `message` is that 16-byte header and `trailer` stands in
//     for the AEAD-sealed content+tag, which HP never touches.
//
// The reference nonce is the first 12 bytes of the S-pad. Because the transport
// case protects a sub-slice, the pad and the trailing payload are invariant
// under protection there too.

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20"
)

type hdrProtEntry struct {
	Kind      string `json:"kind"`
	Pad       string `json:"pad"`
	Message   string `json:"message"`
	Protected string `json:"protected"`
	Trailer   string `json:"trailer"`
}

type hdrProtVectors struct {
	Note    string         `json:"note"`
	Key     string         `json:"key"`
	Entries []hdrProtEntry `json:"entries"`
}

// pattern produces `n` deterministic bytes seeded by `seed`, kept independent
// of any RNG so regenerating the vector is bit-identical.
func pattern(seed byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((int(seed)*31 + i*7 + 1) & 0xff)
	}
	return out
}

func writeHeaderProtectionVectors(outDir string) error {
	key := pattern(0x11, 32)

	specs := []struct {
		kind    string
		padLen  int
		msgLen  int
		trLen   int
		seedOff byte
	}{
		{"initiation", 32, 148, 0, 0},
		{"response", 48, 92, 4, 1},
		{"cookie", 16, 64, 8, 2},
		// Transport HP covers only the 16-byte Type/Receiver/Counter header.
		{"transport", 64, 16, 32, 3},
	}

	var entries []hdrProtEntry
	for _, s := range specs {
		pad := pattern(s.seedOff, s.padLen)
		message := pattern(s.seedOff+0x40, s.msgLen)
		trailer := pattern(s.seedOff+0x80, s.trLen)

		cip, err := chacha20.NewUnauthenticatedCipher(key, pad[:12])
		if err != nil {
			return err
		}
		protected := make([]byte, len(message))
		cip.XORKeyStream(protected, message)

		entries = append(entries, hdrProtEntry{
			Kind:      s.kind,
			Pad:       hex.EncodeToString(pad),
			Message:   hex.EncodeToString(message),
			Protected: hex.EncodeToString(protected),
			Trailer:   hex.EncodeToString(trailer),
		})
	}

	vectors := hdrProtVectors{
		Note: "Go-reference AWG header protection. Raw ChaCha20 " +
			"(chacha20.NewUnauthenticatedCipher, counter 0); nonce = first 12 " +
			"bytes of the S-pad. Initiation/response/cookie XOR the whole " +
			"message (send.go:170,227,275); transport XORs only the 16-byte " +
			"header (send.go:594,640). Produced by tools/golden (see README).",
		Key:     hex.EncodeToString(key),
		Entries: entries,
	}
	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(filepath.Join(outDir, "hdrprot.json"), data, 0o644)
}

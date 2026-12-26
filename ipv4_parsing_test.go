package packemon

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParsedIPv4ExcludesEthernetPadding(t *testing.T) {
	ipPayload := make([]byte, 40)
	ipPayload[0] = 0x45
	binary.BigEndian.PutUint16(ipPayload[2:4], 40)
	ipPayload[9] = IPv4_PROTO_TCP

	ip := ParsedIPv4(ipPayload)
	if got, want := len(ip.Data), 20; got != want {
		t.Fatalf("IPv4.Data length = %d, want %d", got, want)
	}

	ipPayload = append(ipPayload, make([]byte, 6)...)
	ip = ParsedIPv4(ipPayload)
	if got, want := len(ip.Data), 20; got != want {
		t.Fatalf("IPv4.Data length with Ethernet padding = %d, want %d", got, want)
	}
}

func TestParsedIPv4ExcludesOptionsFromL4Data(t *testing.T) {
	ipPayload := make([]byte, 32)
	ipPayload[0] = 0x46
	binary.BigEndian.PutUint16(ipPayload[2:4], 32)
	ipPayload[9] = IPv4_PROTO_UDP
	copy(ipPayload[20:24], []byte{0x01, 0x01, 0x01, 0x01})
	binary.BigEndian.PutUint16(ipPayload[24:26], 0x1234)
	binary.BigEndian.PutUint16(ipPayload[26:28], 0x5678)
	binary.BigEndian.PutUint16(ipPayload[28:30], 8)
	binary.BigEndian.PutUint16(ipPayload[30:32], 0)

	ip := ParsedIPv4(ipPayload)
	if got, want := ip.Options, []byte{0x01, 0x01, 0x01, 0x01}; !bytes.Equal(got, want) {
		t.Fatalf("IPv4.Options = %x, want %x", got, want)
	}
	if got, want := ip.Data, ipPayload[24:32]; !bytes.Equal(got, want) {
		t.Fatalf("IPv4.Data = %x, want %x", got, want)
	}

	udp := ParsedUDP(ip.Data)
	if got, want := udp.SrcPort, uint16(0x1234); got != want {
		t.Fatalf("UDP.SrcPort = 0x%04x, want 0x%04x", got, want)
	}
}

func TestParsedUDPIgnoresBytesBeyondUDPLength(t *testing.T) {
	payload := make([]byte, 16)
	payload[0], payload[1] = 0x12, 0x34
	payload[2], payload[3] = 0x56, 0x78
	binary.BigEndian.PutUint16(payload[4:6], 12)
	copy(payload[8:12], []byte{0xaa, 0xbb, 0xcc, 0xdd})

	udp := ParsedUDP(payload)
	if got, want := udp.Data, []byte{0xaa, 0xbb, 0xcc, 0xdd}; !bytes.Equal(got, want) {
		t.Fatalf("UDP.Data = %x, want %x", got, want)
	}
}

func TestParsedIPv4RejectsShortPayload(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("ParsedIPv4 should panic for a payload shorter than 20 bytes")
		}
	}()
	ParsedIPv4(make([]byte, 19))
}

func TestParsedIPv4RejectsInvalidIHL(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{
			name:    "IHL shorter than 5",
			payload: append([]byte{0x44}, make([]byte, 19)...),
		},
		{
			name:    "IHL exceeds payload",
			payload: append([]byte{0x46}, make([]byte, 23)...),
		},
		{
			name: "total length shorter than IHL",
			payload: func() []byte {
				p := make([]byte, 24)
				p[0] = 0x46
				binary.BigEndian.PutUint16(p[2:4], 20)
				return p
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("ParsedIPv4 should panic")
				}
			}()
			ParsedIPv4(tt.payload)
		})
	}
}

func TestParsedUDPRejectsShortPayload(t *testing.T) {
	if udp := ParsedUDP(make([]byte, 7)); udp != nil {
		t.Fatal("ParsedUDP should return nil for a payload shorter than 8 bytes")
	}
}

func TestParsedUDPRejectsLengthShorterThanHeader(t *testing.T) {
	payload := make([]byte, 8)
	binary.BigEndian.PutUint16(payload[4:6], 7)
	if udp := ParsedUDP(payload); udp != nil {
		t.Fatal("ParsedUDP should return nil for a UDP length shorter than 8")
	}
}

func TestParsedUDPTruncatesLengthBeyondPayload(t *testing.T) {
	payload := make([]byte, 8)
	payload[0], payload[1] = 0x12, 0x34
	payload[2], payload[3] = 0x56, 0x78
	binary.BigEndian.PutUint16(payload[4:6], 48)

	udp := ParsedUDP(payload)
	if udp.Length != 48 {
		t.Fatalf("UDP.Length = %d, want 48", udp.Length)
	}
	if len(udp.Data) != 0 {
		t.Fatalf("UDP.Data length = %d, want 0", len(udp.Data))
	}
}

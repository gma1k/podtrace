package safeelf

import (
	"encoding/binary"
	"testing"
)

func pclnTestHeader(order binary.ByteOrder, magic uint32, ptrSize byte) []byte {
	data := make([]byte, 128)
	order.PutUint32(data, magic)
	data[6] = 1
	data[7] = ptrSize
	return data
}

func TestIsGo12PCLNTabAcceptsEveryGo12Layout(t *testing.T) {
	for _, magic := range []uint32{Go12PCLNTabMagic, Go116PCLNTabMagic, Go118PCLNTabMagic, Go120PCLNTabMagic} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			for _, ptrSize := range []byte{4, 8} {
				if data := pclnTestHeader(order, magic, ptrSize); !IsGo12PCLNTab(data) {
					t.Errorf("magic %#x %v ptr %d was rejected", magic, order, ptrSize)
				}
			}
		}
	}
}

func TestIsGo12PCLNTabRejectsOtherHeaders(t *testing.T) {
	valid := func() []byte { return pclnTestHeader(binary.LittleEndian, Go120PCLNTabMagic, 8) }
	padded, quantum, pointer, unknown := valid(), valid(), valid(), valid()
	padded[4] = 1
	quantum[6] = 3
	pointer[7] = 2
	binary.LittleEndian.PutUint32(unknown, 0x12345678)
	for name, data := range map[string][]byte{
		"too short":     valid()[:15],
		"nonzero pad":   padded,
		"pc quantum 3":  quantum,
		"pointer 2":     pointer,
		"unknown magic": unknown,
	} {
		if IsGo12PCLNTab(data) {
			t.Errorf("%s: accepted", name)
		}
	}
}

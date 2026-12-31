package tui

import (
	"io"
	"unicode/utf8"
)

type keyKind int

const (
	keyRune keyKind = iota
	keyUp
	keyDown
	keyLeft
	keyRight
	keyPageUp
	keyPageDown
	keySpace
	keyBackspace
	keyEsc
	keyCtrlC
	keyCtrlT
	keyCtrlL
)

type keyEvent struct {
	kind keyKind
	r    rune
}

type keyParser struct {
	pending []byte
}

func (p *keyParser) feed(data []byte) []keyEvent {
	p.pending = append(p.pending, data...)
	var out []keyEvent
	for len(p.pending) > 0 {
		b := p.pending[0]
		if b == 0x1b {
			if len(p.pending) == 1 {
				out = append(out, keyEvent{kind: keyEsc})
				p.pending = nil
				continue
			}
			if p.pending[1] == '[' || p.pending[1] == 'O' {
				j := 2
				for j < len(p.pending) && !(p.pending[j] >= 0x40 && p.pending[j] <= 0x7e) {
					j++
				}
				if j >= len(p.pending) {
					return out
				}
				seq := string(p.pending[2 : j+1])
				p.pending = p.pending[j+1:]
				switch seq {
				case "A":
					out = append(out, keyEvent{kind: keyUp})
				case "B":
					out = append(out, keyEvent{kind: keyDown})
				case "C":
					out = append(out, keyEvent{kind: keyRight})
				case "D":
					out = append(out, keyEvent{kind: keyLeft})
				case "5~":
					out = append(out, keyEvent{kind: keyPageUp})
				case "6~":
					out = append(out, keyEvent{kind: keyPageDown})
				}
				continue
			}
			out = append(out, keyEvent{kind: keyEsc})
			p.pending = p.pending[1:]
			continue
		}
		switch b {
		case 0x03:
			out = append(out, keyEvent{kind: keyCtrlC})
			p.pending = p.pending[1:]
		case 0x0c:
			out = append(out, keyEvent{kind: keyCtrlL})
			p.pending = p.pending[1:]
		case 0x14:
			out = append(out, keyEvent{kind: keyCtrlT})
			p.pending = p.pending[1:]
		case 0x7f, 0x08:
			out = append(out, keyEvent{kind: keyBackspace})
			p.pending = p.pending[1:]
		case ' ':
			out = append(out, keyEvent{kind: keySpace})
			p.pending = p.pending[1:]
		case '\r', '\n':
			p.pending = p.pending[1:]
		default:
			r, size := utf8.DecodeRune(p.pending)
			if r == utf8.RuneError && size == 1 {
				p.pending = p.pending[1:]
				continue
			}
			p.pending = p.pending[size:]
			if r >= 0x20 && r != 0x7f {
				out = append(out, keyEvent{kind: keyRune, r: r})
			}
		}
	}
	return out
}

func parseKeys(data []byte) []keyEvent {
	var p keyParser
	return p.feed(data)
}

func readKeys(r io.Reader, out chan<- keyEvent) {
	defer close(out)
	var p keyParser
	buf := make([]byte, 64)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			for _, ev := range p.feed(buf[:n]) {
				out <- ev
			}
		}
		if err != nil {
			return
		}
	}
}

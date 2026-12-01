// Package conftok tokenizes nginx configuration well enough to locate blocks
// and directives: it understands comments, quoted strings, escapes and nested
// braces. It does not validate; nginx -t does that.
package conftok

import (
	"fmt"
	"strings"
)

// Directive is one statement: "name args;" or "name args { ... }".
type Directive struct {
	Name       string
	Args       []string
	Block      []Directive
	HasBlock   bool
	Start, End int // byte offsets of the statement in the source; End is past ';' or '}'
	BlockClose int // offset of the closing '}' when HasBlock
}

type token struct {
	text    string
	pos     int
	special byte // '{', '}' or ';', 0 for a word
}

func tokenize(src string) ([]token, error) {
	var toks []token
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '{' || c == '}' || c == ';':
			toks = append(toks, token{pos: i, special: c})
			i++
		case c == '"' || c == '\'':
			start := i
			var b strings.Builder
			for i++; ; i++ {
				if i >= len(src) {
					return nil, fmt.Errorf("unterminated quote at offset %d", start)
				}
				if src[i] == '\\' && i+1 < len(src) {
					i++
					b.WriteByte(src[i])
					continue
				}
				if src[i] == c {
					i++
					break
				}
				b.WriteByte(src[i])
			}
			toks = append(toks, token{text: b.String(), pos: start})
		default:
			start := i
			for i < len(src) {
				c := src[i]
				if c == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				// "${var}" inside a word is not a block.
				if c == '{' && i > start && src[i-1] == '$' {
					for i < len(src) && src[i] != '}' {
						i++
					}
					continue
				}
				if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '{' || c == '}' {
					break
				}
				i++
			}
			toks = append(toks, token{text: src[start:i], pos: start})
		}
	}
	return toks, nil
}

// Parse returns the top-level directives of src.
func Parse(src string) ([]Directive, error) {
	toks, err := tokenize(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	dirs, err := p.block(false)
	if err != nil {
		return nil, err
	}
	return dirs, nil
}

type parser struct {
	toks []token
	i    int
}

func (p *parser) block(nested bool) ([]Directive, error) {
	var out []Directive
	for p.i < len(p.toks) {
		t := p.toks[p.i]
		if t.special == '}' {
			if !nested {
				return nil, fmt.Errorf("unexpected } at offset %d", t.pos)
			}
			return out, nil
		}
		if t.special != 0 {
			return nil, fmt.Errorf("unexpected %c at offset %d", t.special, t.pos)
		}
		d := Directive{Name: t.text, Start: t.pos}
		p.i++
		for {
			if p.i >= len(p.toks) {
				return nil, fmt.Errorf("directive %q at offset %d is not terminated", d.Name, d.Start)
			}
			t := p.toks[p.i]
			p.i++
			if t.special == ';' {
				d.End = t.pos + 1
				break
			}
			if t.special == '{' {
				d.HasBlock = true
				inner, err := p.block(true)
				if err != nil {
					return nil, err
				}
				if p.i >= len(p.toks) {
					return nil, fmt.Errorf("block %q at offset %d is not closed", d.Name, d.Start)
				}
				d.Block, d.BlockClose, d.End = inner, p.toks[p.i].pos, p.toks[p.i].pos+1
				p.i++
				break
			}
			if t.special == '}' {
				return nil, fmt.Errorf("unexpected } at offset %d", t.pos)
			}
			d.Args = append(d.Args, t.text)
		}
		out = append(out, d)
	}
	if nested {
		return nil, fmt.Errorf("missing }")
	}
	return out, nil
}

// Find returns the directives called name directly inside dirs.
func Find(dirs []Directive, name string) []Directive {
	var out []Directive
	for _, d := range dirs {
		if d.Name == name {
			out = append(out, d)
		}
	}
	return out
}

// Walk calls fn for every directive in the tree, depth first.
func Walk(dirs []Directive, fn func(d Directive, parents []string)) {
	var walk func([]Directive, []string)
	walk = func(ds []Directive, parents []string) {
		for _, d := range ds {
			fn(d, parents)
			if d.HasBlock {
				walk(d.Block, append(parents[:len(parents):len(parents)], d.Name))
			}
		}
	}
	walk(dirs, nil)
}

// File is one configuration file from an "nginx -T" dump.
type File struct {
	Path string
	Body string
}

// SplitDump splits the output of "nginx -T" into its files. nginx prints each
// file after a "# configuration file <path>:" line.
func SplitDump(dump string) []File {
	const marker = "# configuration file "
	var files []File
	for _, line := range strings.SplitAfter(dump, "\n") {
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, marker) && strings.HasSuffix(trimmed, ":") {
			files = append(files, File{Path: strings.TrimSuffix(strings.TrimPrefix(trimmed, marker), ":")})
			continue
		}
		if len(files) > 0 {
			files[len(files)-1].Body += line
		}
	}
	return files
}

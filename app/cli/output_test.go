package cli

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostile pairs text a stranger could choose with how it must be shown.
var hostile = []struct{ in, want string }{
	{"\x1b[31mred\x1b[0m", `\x1b[31mred\x1b[0m`},
	{"a\rb", `a\rb`},
	{"a\tb", `a\tb`},
	{"a\nb", `a\nb`},
	{"a\u202eb", `a\u202eb`},
	{"a\u009bb", `a\u009bb`},
	{"a\x7fb", `a\x7fb`},
	{"a\x00b", `a\x00b`},
	{"a\x9bb\xff", `a\x9bb\xff`},
}

const plain = `José 日本 "x" 'y' \n ` + "\ufffd"

func TestSafeText(t *testing.T) {
	for _, tt := range hostile {
		assert.Equal(t, tt.want, safeText(tt.in), "%q", tt.in)
	}
	assert.Equal(t, plain, safeText(plain))
}

func TestPrinter_TextModeEscapesControlCharacters(t *testing.T) {
	writes := map[string]func(p *printer, v string){
		"table cell":  func(p *printer, v string) { p.Table([]string{"H"}, [][]string{{v}}) },
		"field value": func(p *printer, v string) { p.Fields("label:", v) },
		"note":        func(p *printer, v string) { p.Notef("note %s", v) },
	}
	prefix := map[string]string{"table cell": "H\n", "field value": "label:  ", "note": "note "}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			for _, tt := range append(hostile, struct{ in, want string }{plain, plain}) {
				var out bytes.Buffer
				write(&printer{out: &out, err: &out}, tt.in)
				assert.Equal(t, prefix[name]+tt.want+"\n", out.String(), "%q", tt.in)
			}
		})
	}
}

func TestPrinter_JSONIsNotRewritten(t *testing.T) {
	var out bytes.Buffer
	p := &printer{out: &out, err: &out, json: true}
	require.NoError(t, p.JSON(map[string]string{"v": "\x1b\u202eJosé"}))
	assert.Equal(t, "{\n  \"v\": \"\\u001b\u202eJosé\"\n}\n", out.String())
}

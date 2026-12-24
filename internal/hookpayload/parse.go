package hookpayload

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
)

// maxDepth bounds multipart nesting. A message nested deeper than this is
// not a message anyone wrote; it is an attempt to make this parser recurse.
const maxDepth = 10

// maxAttachments bounds how many parts become attachments, for the same
// reason: the payload is built in memory and posted whole.
const maxAttachments = 100

// parseMessage extracts the JSON view of a message. It never returns an
// error: an unparseable message still gets delivered, with empty fields.
func parseMessage(raw []byte) messageJSON {
	out := messageJSON{
		From:        []addressJSON{},
		To:          []addressJSON{},
		CC:          []addressJSON{},
		ReplyTo:     []addressJSON{},
		Headers:     map[string][]string{},
		Attachments: []attachmentJSON{},
	}

	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out
	}

	dec := new(mime.WordDecoder)
	decode := func(s string) string {
		d, err := dec.DecodeHeader(s)
		if err != nil {
			return s
		}
		return d
	}

	out.MessageID = m.Header.Get("Message-ID")
	out.Subject = decode(m.Header.Get("Subject"))
	out.Date = m.Header.Get("Date")
	out.From = parseAddressList(m.Header.Get("From"), decode)
	out.To = parseAddressList(m.Header.Get("To"), decode)
	out.CC = parseAddressList(m.Header.Get("Cc"), decode)
	out.ReplyTo = parseAddressList(m.Header.Get("Reply-To"), decode)
	for k, vs := range m.Header {
		decoded := make([]string, len(vs))
		for i, v := range vs {
			decoded[i] = decode(v)
		}
		out.Headers[k] = decoded
	}

	// The message itself is nobody's alternative: false.
	walkPart(&out, m.Header.Get("Content-Type"), m.Header.Get("Content-Transfer-Encoding"), "", m.Body, 0, false)
	return out
}

func parseAddressList(header string, decode func(string) string) []addressJSON {
	out := []addressJSON{}
	if header == "" {
		return out
	}
	list, err := (&mail.AddressParser{WordDecoder: new(mime.WordDecoder)}).ParseList(header)
	if err != nil {
		// An unparseable list still tells the receiver something; hand back
		// the raw string as an address with no name rather than nothing.
		return []addressJSON{{Address: strings.TrimSpace(decode(header))}}
	}
	for _, a := range list {
		out = append(out, addressJSON{Name: a.Name, Address: a.Address})
	}
	return out
}

// walkPart fills text, html and attachments from one MIME part, recursing
// into multiparts. disposition is the parent's Content-Disposition, which is
// what distinguishes an inline text part from an attached .txt file.
// walkPart fills text, html and attachments from one MIME part, recursing
// into multiparts.
//
// inAlternative says whether this part is a direct child of a
// multipart/alternative, which decides what happens when two parts claim the
// same slot. RFC 2046 §5.1.4 puts an alternative's parts "in increasing
// order of faithfulness", so there the last rendition wins; everywhere else
// the first does, because a multipart/mixed's parts are pieces of one
// message rather than competing versions of it, and a quoted forward must
// not displace the body the sender wrote.
func walkPart(out *messageJSON, contentType, encoding, disposition string, body io.Reader, depth int, inAlternative bool) {
	if depth > maxDepth {
		return
	}

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		// RFC 2045: a part with no or unparseable Content-Type is text/plain.
		mediaType, params = "text/plain", map[string]string{}
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}
		mr := multipart.NewReader(body, boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				return
			}
			walkPart(out,
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part, depth+1, mediaType == "multipart/alternative")
			_ = part.Close()
		}
	}

	decoded, err := io.ReadAll(decodeReader(body, encoding))
	if err != nil {
		return
	}

	filename := attachmentFilename(disposition, params)
	if filename != "" {
		if len(out.Attachments) < maxAttachments {
			out.Attachments = append(out.Attachments, attachmentJSON{
				Filename:    filename,
				ContentType: mediaType,
				Size:        len(decoded),
				Content:     decoded,
			})
		}
		return
	}

	switch mediaType {
	case "text/plain":
		if out.TextBody == "" || inAlternative {
			out.TextBody = string(decoded)
		}
	case "text/html":
		if out.HTMLBody == "" || inAlternative {
			out.HTMLBody = string(decoded)
		}
	}
}

// attachmentFilename returns the filename a part should be attached under,
// or "" when the part is body text rather than an attachment.
func attachmentFilename(disposition string, ctParams map[string]string) string {
	if disposition != "" {
		if dispType, dispParams, err := mime.ParseMediaType(disposition); err == nil {
			if name := dispParams["filename"]; name != "" {
				return name
			}
			// An attachment disposition with no filename is still an
			// attachment; name it so it is not silently swallowed as body.
			if dispType == "attachment" {
				return "attachment"
			}
		}
	}
	// Some senders put the name only on Content-Type.
	return ctParams["name"]
}

func decodeReader(r io.Reader, encoding string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}
